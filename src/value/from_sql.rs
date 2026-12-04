//! Conversion from [`Value`] into Rust types.

use bytes::Bytes;
use chrono::{DateTime, FixedOffset, NaiveDate, NaiveDateTime};

use super::Value;
use crate::error::{Error, Result};
use crate::types::{
    LobValue, OracleDate, OracleNumber, OracleString, OracleTimestamp, OracleVector, RefCursor,
    RowId,
};

/// A type that can be read from a column [`Value`].
///
/// The lifetime `'a` is the lifetime of the borrowed value, which lets
/// implementations for `&'a str` and `&'a [u8]` return slices of the row
/// itself, and therefore of the network buffer it was decoded from, with no
/// copy:
///
/// ```rust,no_run
/// # async fn example(conn: oracle_rs::Connection) -> oracle_rs::Result<()> {
/// let result = conn.query("SELECT name FROM users", &[]).await?;
/// for row in &result {
///     let name: &str = row.get(0)?; // no allocation
///     println!("{name}");
/// }
/// # Ok(())
/// # }
/// ```
///
/// Use `Option<T>` for nullable columns; non-`Option` types return
/// [`Error::UnexpectedNull`] for NULL.
pub trait FromSql<'a>: Sized {
    /// Convert a borrowed value.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnexpectedNull`] for NULL (unless `Self` is an `Option`),
    /// [`Error::TypeMismatch`] if the value has an incompatible type, or
    /// [`Error::DataConversionError`] if it does not fit.
    fn from_sql(value: &'a Value) -> Result<Self>;
}

fn mismatch<T>(expected: &'static str, value: &Value) -> Result<T> {
    if value.is_null() {
        Err(Error::UnexpectedNull)
    } else {
        Err(Error::TypeMismatch {
            expected,
            actual: value.kind(),
        })
    }
}

impl<'a, T: FromSql<'a>> FromSql<'a> for Option<T> {
    fn from_sql(value: &'a Value) -> Result<Self> {
        match value {
            Value::Null | Value::Lob(LobValue::Null) => Ok(None),
            other => T::from_sql(other).map(Some),
        }
    }
}

impl<'a> FromSql<'a> for &'a Value {
    fn from_sql(value: &'a Value) -> Result<Self> {
        Ok(value)
    }
}

impl FromSql<'_> for Value {
    fn from_sql(value: &Value) -> Result<Self> {
        Ok(value.clone())
    }
}

impl<'a> FromSql<'a> for &'a str {
    fn from_sql(value: &'a Value) -> Result<Self> {
        match value {
            Value::String(s) => Ok(s.as_str()),
            Value::Number(n) => Ok(n.as_str()),
            other => mismatch("&str", other),
        }
    }
}

impl FromSql<'_> for OracleString {
    fn from_sql(value: &Value) -> Result<Self> {
        match value {
            Value::String(s) => Ok(s.clone()),
            Value::Number(n) => Ok(OracleString::from(n.as_str())),
            other => mismatch("OracleString", other),
        }
    }
}

impl FromSql<'_> for String {
    /// Converts strings and NUMBERs; other scalar types use their `Display` form.
    fn from_sql(value: &Value) -> Result<Self> {
        match value {
            Value::String(s) => Ok(s.as_str().to_owned()),
            Value::Null | Value::Lob(LobValue::Null) => Err(Error::UnexpectedNull),
            Value::Number(_)
            | Value::Integer(_)
            | Value::Float(_)
            | Value::Boolean(_)
            | Value::Date(_)
            | Value::Timestamp(_)
            | Value::RowId(_)
            | Value::Json(_) => Ok(value.to_string()),
            other => mismatch("String", other),
        }
    }
}

impl<'a> FromSql<'a> for &'a [u8] {
    fn from_sql(value: &'a Value) -> Result<Self> {
        match value {
            Value::Bytes(b) => Ok(b),
            Value::String(s) => Ok(s.as_bytes()),
            Value::Lob(LobValue::Inline(b)) => Ok(b),
            other => mismatch("&[u8]", other),
        }
    }
}

impl FromSql<'_> for Bytes {
    fn from_sql(value: &Value) -> Result<Self> {
        match value {
            Value::Bytes(b) | Value::Lob(LobValue::Inline(b)) => Ok(b.clone()),
            Value::String(s) => Ok(s.clone().into_bytes()),
            other => mismatch("Bytes", other),
        }
    }
}

impl FromSql<'_> for Vec<u8> {
    fn from_sql(value: &Value) -> Result<Self> {
        <&[u8]>::from_sql(value).map(<[u8]>::to_vec)
    }
}

impl FromSql<'_> for i64 {
    #[allow(clippy::cast_possible_truncation)]
    fn from_sql(value: &Value) -> Result<Self> {
        match value {
            Value::Integer(i) => Ok(*i),
            Value::Number(n) => n.to_i64(),
            Value::Boolean(b) => Ok(i64::from(*b)),
            Value::Float(f) if f.fract() == 0.0 && f.is_finite() => Ok(*f as i64),
            Value::String(s) => s
                .trim()
                .parse()
                .map_err(|_| Error::DataConversionError(format!("{s:?} is not an integer"))),
            other => mismatch("i64", other),
        }
    }
}

macro_rules! from_sql_via_i64 {
    ($($t:ty),*) => {$(
        impl FromSql<'_> for $t {
            fn from_sql(value: &Value) -> Result<Self> {
                let wide = i64::from_sql(value)?;
                <$t>::try_from(wide).map_err(|_| {
                    Error::DataConversionError(format!(
                        "{wide} out of range for {}",
                        stringify!($t)
                    ))
                })
            }
        }
    )*};
}

from_sql_via_i64!(i8, i16, i32, u8, u16, u32, u64, usize, isize);

impl FromSql<'_> for f64 {
    #[allow(clippy::cast_precision_loss)]
    fn from_sql(value: &Value) -> Result<Self> {
        match value {
            Value::Float(f) => Ok(*f),
            Value::Integer(i) => Ok(*i as f64),
            Value::Number(n) => n.to_f64(),
            Value::String(s) => s
                .trim()
                .parse()
                .map_err(|_| Error::DataConversionError(format!("{s:?} is not a number"))),
            other => mismatch("f64", other),
        }
    }
}

impl FromSql<'_> for f32 {
    #[allow(clippy::cast_possible_truncation)]
    fn from_sql(value: &Value) -> Result<Self> {
        f64::from_sql(value).map(|f| f as f32)
    }
}

impl FromSql<'_> for bool {
    fn from_sql(value: &Value) -> Result<Self> {
        match value {
            Value::Boolean(b) => Ok(*b),
            Value::Integer(_) | Value::Number(_) => i64::from_sql(value).map(|i| i != 0),
            other => mismatch("bool", other),
        }
    }
}

macro_rules! from_sql_variant {
    ($t:ty, $variant:ident) => {
        impl FromSql<'_> for $t {
            fn from_sql(value: &Value) -> Result<Self> {
                match value {
                    Value::$variant(v) => Ok(v.clone()),
                    other => mismatch(stringify!($t), other),
                }
            }
        }
    };
}

from_sql_variant!(OracleNumber, Number);
from_sql_variant!(RowId, RowId);
from_sql_variant!(LobValue, Lob);
from_sql_variant!(serde_json::Value, Json);
from_sql_variant!(OracleVector, Vector);
from_sql_variant!(RefCursor, Cursor);
from_sql_variant!(crate::dbobject::DbObject, Collection);

impl FromSql<'_> for OracleDate {
    fn from_sql(value: &Value) -> Result<Self> {
        match value {
            Value::Date(d) => Ok(d.clone()),
            Value::Timestamp(ts) => Ok(ts.to_date()),
            other => mismatch("OracleDate", other),
        }
    }
}

impl FromSql<'_> for OracleTimestamp {
    fn from_sql(value: &Value) -> Result<Self> {
        match value {
            Value::Timestamp(ts) => Ok(ts.clone()),
            Value::Date(d) => Ok(OracleTimestamp::from(d.clone())),
            other => mismatch("OracleTimestamp", other),
        }
    }
}

fn naive_from_parts(
    (year, month, day): (i32, u8, u8),
    (hour, minute, second): (u8, u8, u8),
    micros: u32,
) -> Result<NaiveDateTime> {
    NaiveDate::from_ymd_opt(year, month.into(), day.into())
        .and_then(|d| {
            d.and_hms_micro_opt(hour.into(), minute.into(), second.into(), micros)
        })
        .ok_or_else(|| {
            Error::DataConversionError(format!(
                "invalid date/time {year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}"
            ))
        })
}

impl FromSql<'_> for NaiveDateTime {
    fn from_sql(value: &Value) -> Result<Self> {
        let ts = OracleTimestamp::from_sql(value).map_err(|e| match e {
            Error::TypeMismatch { actual, .. } => Error::TypeMismatch {
                expected: "NaiveDateTime",
                actual,
            },
            other => other,
        })?;
        naive_from_parts(
            (ts.year, ts.month, ts.day),
            (ts.hour, ts.minute, ts.second),
            ts.microsecond,
        )
    }
}

impl FromSql<'_> for NaiveDate {
    fn from_sql(value: &Value) -> Result<Self> {
        NaiveDateTime::from_sql(value).map(|dt| dt.date())
    }
}

impl FromSql<'_> for DateTime<FixedOffset> {
    /// The wall-clock fields of a TIMESTAMP WITH TIME ZONE are in the stored
    /// offset; values without a time zone are treated as UTC.
    fn from_sql(value: &Value) -> Result<Self> {
        let ts = OracleTimestamp::from_sql(value)?;
        let naive = naive_from_parts(
            (ts.year, ts.month, ts.day),
            (ts.hour, ts.minute, ts.second),
            ts.microsecond,
        )?;
        let offset_secs =
            i32::from(ts.tz_hour_offset) * 3600 + i32::from(ts.tz_minute_offset) * 60;
        let offset = FixedOffset::east_opt(offset_secs).ok_or_else(|| {
            Error::DataConversionError(format!("invalid time zone offset {offset_secs}s"))
        })?;
        naive
            .and_local_timezone(offset)
            .single()
            .ok_or_else(|| Error::DataConversionError("ambiguous local time".to_string()))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn str_borrows_without_copy() {
        let packet = Bytes::from_static(b"..hello..");
        let value = Value::String(OracleString::from_utf8(packet.slice(2..7)).unwrap());
        let s: &str = FromSql::from_sql(&value).unwrap();
        assert_eq!(s, "hello");
        assert_eq!(s.as_ptr(), packet[2..].as_ptr());
    }

    #[test]
    fn numbers() {
        let n = Value::Number(OracleNumber::new("42"));
        assert_eq!(i64::from_sql(&n).unwrap(), 42);
        assert_eq!(i32::from_sql(&n).unwrap(), 42);
        assert_eq!(<&str>::from_sql(&n).unwrap(), "42");
        assert!((f64::from_sql(&n).unwrap() - 42.0).abs() < f64::EPSILON);
        assert!(u8::from_sql(&Value::Integer(300)).is_err());
    }

    #[test]
    fn nulls() {
        assert!(matches!(i64::from_sql(&Value::Null), Err(Error::UnexpectedNull)));
        assert_eq!(Option::<i64>::from_sql(&Value::Null).unwrap(), None);
        assert_eq!(Option::<&str>::from_sql(&Value::from("x")).unwrap(), Some("x"));
    }

    #[test]
    fn mismatch_reports_kind() {
        let err = i64::from_sql(&Value::Boolean(true).clone()).map(|_| ());
        assert!(err.is_ok());
        let err = <&str>::from_sql(&Value::Integer(1)).unwrap_err();
        assert!(matches!(err, Error::TypeMismatch { actual: "integer", .. }));
    }

    #[test]
    fn chrono_conversion() {
        let v = Value::Timestamp(OracleTimestamp::new(2024, 1, 2, 3, 4, 5, 6));
        let dt = NaiveDateTime::from_sql(&v).unwrap();
        assert_eq!(dt.to_string(), "2024-01-02 03:04:05.000006");
    }
}
