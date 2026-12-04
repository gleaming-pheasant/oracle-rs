//! `From` conversions into [`Value`].

use bytes::Bytes;
use chrono::{Datelike, NaiveDate, NaiveDateTime, Timelike};

use super::Value;
use crate::dbobject::DbObject;
use crate::types::{
    LobLocator, LobValue, OracleDate, OracleNumber, OracleString, OracleTimestamp, OracleVector,
    RefCursor, RowId,
};

macro_rules! from_integer {
    ($($t:ty),*) => {$(
        impl From<$t> for Value {
            fn from(v: $t) -> Self {
                Value::Integer(i64::from(v))
            }
        }
    )*};
}

from_integer!(i8, i16, i32, i64, u8, u16, u32);

impl From<f32> for Value {
    fn from(v: f32) -> Self {
        Value::Float(f64::from(v))
    }
}

impl From<f64> for Value {
    fn from(v: f64) -> Self {
        Value::Float(v)
    }
}

impl From<bool> for Value {
    fn from(v: bool) -> Self {
        Value::Boolean(v)
    }
}

impl From<OracleString> for Value {
    fn from(v: OracleString) -> Self {
        Value::String(v)
    }
}

impl From<String> for Value {
    fn from(v: String) -> Self {
        Value::String(v.into())
    }
}

impl From<&str> for Value {
    fn from(v: &str) -> Self {
        Value::String(v.into())
    }
}

impl From<&String> for Value {
    fn from(v: &String) -> Self {
        Value::String(v.into())
    }
}

impl From<Bytes> for Value {
    fn from(v: Bytes) -> Self {
        Value::Bytes(v)
    }
}

impl From<Vec<u8>> for Value {
    fn from(v: Vec<u8>) -> Self {
        Value::Bytes(v.into())
    }
}

impl From<&[u8]> for Value {
    fn from(v: &[u8]) -> Self {
        Value::Bytes(Bytes::copy_from_slice(v))
    }
}

impl<T: Into<Value>> From<Option<T>> for Value {
    fn from(v: Option<T>) -> Self {
        v.map_or(Value::Null, Into::into)
    }
}

impl From<OracleNumber> for Value {
    fn from(v: OracleNumber) -> Self {
        Value::Number(v)
    }
}

impl From<OracleDate> for Value {
    fn from(v: OracleDate) -> Self {
        Value::Date(v)
    }
}

impl From<OracleTimestamp> for Value {
    fn from(v: OracleTimestamp) -> Self {
        Value::Timestamp(v)
    }
}

impl From<RowId> for Value {
    fn from(v: RowId) -> Self {
        Value::RowId(v)
    }
}

impl From<LobValue> for Value {
    fn from(v: LobValue) -> Self {
        Value::Lob(v)
    }
}

impl From<LobLocator> for Value {
    fn from(v: LobLocator) -> Self {
        Value::Lob(LobValue::locator(v))
    }
}

impl From<serde_json::Value> for Value {
    fn from(v: serde_json::Value) -> Self {
        Value::Json(v)
    }
}

impl From<OracleVector> for Value {
    fn from(v: OracleVector) -> Self {
        Value::Vector(v)
    }
}

impl From<Vec<f32>> for Value {
    fn from(v: Vec<f32>) -> Self {
        Value::Vector(OracleVector::float32(v))
    }
}

impl From<Vec<f64>> for Value {
    fn from(v: Vec<f64>) -> Self {
        Value::Vector(OracleVector::float64(v))
    }
}

impl From<RefCursor> for Value {
    fn from(v: RefCursor) -> Self {
        Value::Cursor(v)
    }
}

impl From<DbObject> for Value {
    fn from(v: DbObject) -> Self {
        Value::Collection(v)
    }
}

// --- chrono -------------------------------------------------------------------

#[allow(clippy::cast_possible_truncation)] // chrono guarantees the ranges
fn timestamp_from_naive(dt: &NaiveDateTime) -> OracleTimestamp {
    OracleTimestamp::new(
        dt.year(),
        dt.month() as u8,
        dt.day() as u8,
        dt.hour() as u8,
        dt.minute() as u8,
        dt.second() as u8,
        dt.nanosecond() / 1000,
    )
}

impl From<NaiveDateTime> for Value {
    /// Binds as a TIMESTAMP (microsecond precision).
    fn from(v: NaiveDateTime) -> Self {
        Value::Timestamp(timestamp_from_naive(&v))
    }
}

impl From<NaiveDate> for Value {
    /// Binds as a DATE at midnight.
    #[allow(clippy::cast_possible_truncation)]
    fn from(v: NaiveDate) -> Self {
        Value::Date(OracleDate::new(v.year(), v.month() as u8, v.day() as u8, 0, 0, 0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integers_and_options() {
        assert!(matches!(Value::from(7u8), Value::Integer(7)));
        assert!(matches!(Value::from(None::<i32>), Value::Null));
        assert!(matches!(Value::from(Some("x")), Value::String(_)));
    }

    #[test]
    fn chrono_round_trip_fields() {
        let dt = NaiveDate::from_ymd_opt(2024, 2, 29)
            .and_then(|d| d.and_hms_micro_opt(13, 14, 15, 123_456));
        let Some(dt) = dt else { return };
        match Value::from(dt) {
            Value::Timestamp(ts) => {
                assert_eq!((ts.year, ts.month, ts.day), (2024, 2, 29));
                assert_eq!(ts.microsecond, 123_456);
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}
