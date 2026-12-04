//! Dynamically-typed Oracle values, and conversion to and from Rust types.
//!
//! * [`Value`] is the dynamically-typed representation of a column or bind value.
//! * [`FromSql`] converts a borrowed [`Value`] into a Rust type. Implementations
//!   for `&str` and `&[u8]` borrow straight from the received network buffer.
//! * [`ToSql`] converts a Rust value into a bind parameter. Implementations for
//!   `&str`, `String` and `&[u8]` are written to the wire without being copied
//!   into an intermediate `Value`.

mod convert;
mod from_sql;
mod to_sql;

use std::fmt;

use bytes::Bytes;

pub use from_sql::FromSql;
pub use to_sql::{BindValue, ToSql};

use crate::dbobject::DbObject;
use crate::types::{
    LobValue, OracleDate, OracleNumber, OracleString, OracleTimestamp, OracleVector, RefCursor,
    RowId,
};

/// A value from (or for) an Oracle column.
///
/// This enum covers all the data types that can be returned from Oracle queries.
/// Prefer [`Row::get`](crate::Row::get) for typed access; the `as_*` methods are
/// available when working with values dynamically.
///
/// Text and binary values share the buffer they were received in: they are
/// [`OracleString`] and [`Bytes`] rather than `String` and `Vec<u8>`, so
/// decoding a row does not allocate per column.
///
/// # Example
///
/// ```rust
/// use oracle_rs::Value;
///
/// fn describe(value: &Value) -> String {
///     match value {
///         Value::Null => "NULL".to_string(),
///         Value::String(s) => format!("string {s}"),
///         Value::Integer(i) => format!("integer {i}"),
///         other => format!("other {other}"),
///     }
/// }
///
/// assert_eq!(describe(&Value::from("hi")), "string hi");
/// assert_eq!(describe(&Value::from(42)), "integer 42");
/// ```
#[derive(Debug, Clone, Default)]
pub enum Value {
    /// NULL value
    #[default]
    Null,
    /// String value (VARCHAR2, CHAR, LONG)
    String(OracleString),
    /// Byte array (RAW, LONG RAW)
    Bytes(Bytes),
    /// Integer value (bind values and integral values decoded from binary formats)
    Integer(i64),
    /// Floating point value (BINARY_FLOAT, BINARY_DOUBLE)
    Float(f64),
    /// Oracle NUMBER, kept in its exact decimal text form
    Number(OracleNumber),
    /// Date value
    Date(OracleDate),
    /// Timestamp value (with optional timezone)
    Timestamp(OracleTimestamp),
    /// ROWID value
    RowId(RowId),
    /// Boolean value
    Boolean(bool),
    /// LOB value (CLOB, BLOB, BFILE)
    Lob(LobValue),
    /// JSON value (Oracle 21c+, stored as OSON binary format)
    Json(serde_json::Value),
    /// Vector value (Oracle 23ai+, for AI/ML embeddings)
    Vector(OracleVector),
    /// REF CURSOR value (SYS_REFCURSOR from PL/SQL)
    Cursor(RefCursor),
    /// Collection or object value (VARRAY, nested table, object type)
    Collection(DbObject),
}

impl Value {
    /// Check if this value is NULL
    #[must_use]
    pub fn is_null(&self) -> bool {
        matches!(self, Value::Null)
    }

    /// Try to get as a string slice.
    ///
    /// This borrows from the value (and so from the packet it was received in);
    /// it never allocates.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Try to get as an integer.
    ///
    /// NUMBER values are converted if they are integral and in range; floats are
    /// truncated towards zero.
    #[must_use]
    #[allow(clippy::cast_possible_truncation)]
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Value::Integer(i) => Some(*i),
            Value::Float(f) => Some(*f as i64),
            Value::Number(n) => n.to_i64().ok(),
            _ => None,
        }
    }

    /// Try to get as a float
    #[must_use]
    #[allow(clippy::cast_precision_loss)]
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Value::Float(f) => Some(*f),
            Value::Integer(i) => Some(*i as f64),
            Value::Number(n) => n.to_f64().ok(),
            _ => None,
        }
    }

    /// Try to get as bytes (RAW data, or the UTF-8 bytes of a string)
    #[must_use]
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Bytes(b) => Some(b),
            Value::String(s) => Some(s.as_bytes()),
            _ => None,
        }
    }

    /// Try to get as a boolean
    #[must_use]
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Boolean(b) => Some(*b),
            Value::Integer(i) => Some(*i != 0),
            Value::Number(n) => n.to_i64().ok().map(|i| i != 0),
            _ => None,
        }
    }

    /// Try to get as an exact NUMBER
    #[must_use]
    pub fn as_number(&self) -> Option<&OracleNumber> {
        match self {
            Value::Number(n) => Some(n),
            _ => None,
        }
    }

    /// Try to get as a date
    #[must_use]
    pub fn as_date(&self) -> Option<&OracleDate> {
        match self {
            Value::Date(d) => Some(d),
            _ => None,
        }
    }

    /// Try to get as a timestamp
    #[must_use]
    pub fn as_timestamp(&self) -> Option<&OracleTimestamp> {
        match self {
            Value::Timestamp(ts) => Some(ts),
            _ => None,
        }
    }

    /// Try to get as a JSON value
    #[must_use]
    pub fn as_json(&self) -> Option<&serde_json::Value> {
        match self {
            Value::Json(j) => Some(j),
            _ => None,
        }
    }

    /// Try to get as a vector
    #[must_use]
    pub fn as_vector(&self) -> Option<&OracleVector> {
        match self {
            Value::Vector(v) => Some(v),
            _ => None,
        }
    }

    /// Try to get as a LOB
    #[must_use]
    pub fn as_lob(&self) -> Option<&LobValue> {
        match self {
            Value::Lob(lob) => Some(lob),
            _ => None,
        }
    }

    /// Try to get as a REF CURSOR
    #[must_use]
    pub fn as_cursor(&self) -> Option<&RefCursor> {
        match self {
            Value::Cursor(cursor) => Some(cursor),
            _ => None,
        }
    }

    /// Try to get cursor ID (for REF CURSOR)
    #[must_use]
    pub fn as_cursor_id(&self) -> Option<u16> {
        self.as_cursor().map(RefCursor::cursor_id)
    }

    /// Try to get as a collection (VARRAY, Nested Table)
    #[must_use]
    pub fn as_collection(&self) -> Option<&DbObject> {
        match self {
            Value::Collection(obj) => Some(obj),
            _ => None,
        }
    }

    /// A short name for the kind of value, used in conversion error messages.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Value::Null => "NULL",
            Value::String(_) => "string",
            Value::Bytes(_) => "bytes",
            Value::Integer(_) => "integer",
            Value::Float(_) => "float",
            Value::Number(_) => "number",
            Value::Date(_) => "date",
            Value::Timestamp(_) => "timestamp",
            Value::RowId(_) => "rowid",
            Value::Boolean(_) => "boolean",
            Value::Lob(_) => "LOB",
            Value::Json(_) => "JSON",
            Value::Vector(_) => "vector",
            Value::Cursor(_) => "cursor",
            Value::Collection(_) => "collection",
        }
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Null => f.write_str("NULL"),
            Value::String(s) => f.write_str(s),
            Value::Bytes(b) => write!(f, "<{} bytes>", b.len()),
            Value::Integer(i) => write!(f, "{i}"),
            Value::Float(fl) => write!(f, "{fl}"),
            Value::Number(n) => f.write_str(n.as_str()),
            Value::Date(d) => write!(
                f,
                "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
                d.year, d.month, d.day, d.hour, d.minute, d.second
            ),
            Value::Timestamp(ts) => {
                write!(
                    f,
                    "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:06}",
                    ts.year, ts.month, ts.day, ts.hour, ts.minute, ts.second, ts.microsecond
                )?;
                if ts.has_timezone() {
                    write!(f, " {:+03}:{:02}", ts.tz_hour_offset, ts.tz_minute_offset)?;
                }
                Ok(())
            }
            Value::RowId(r) => write!(f, "{r}"),
            Value::Boolean(b) => write!(f, "{b}"),
            Value::Lob(lob) => match lob {
                LobValue::Null => f.write_str("NULL"),
                LobValue::Empty => f.write_str("<empty LOB>"),
                LobValue::Inline(data) => write!(f, "<LOB: {} bytes inline>", data.len()),
                LobValue::Locator(loc) => write!(f, "<LOB: {} bytes, locator>", loc.size()),
            },
            Value::Json(json) => write!(f, "{json}"),
            Value::Vector(vec) => write!(f, "<VECTOR: {} dimensions>", vec.dimensions()),
            Value::Cursor(cursor) => write!(
                f,
                "<CURSOR: id={}, {} columns>",
                cursor.cursor_id(),
                cursor.column_count()
            ),
            Value::Collection(obj) => {
                if obj.is_collection {
                    write!(f, "<COLLECTION {}: {} elements>", obj.type_name, obj.elements.len())
                } else {
                    write!(f, "<OBJECT {}: {} attributes>", obj.type_name, obj.values.len())
                }
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn test_value_null() {
        let v = Value::Null;
        assert!(v.is_null());
        assert!(v.as_str().is_none());
        assert!(v.as_i64().is_none());
    }

    #[test]
    fn test_value_string() {
        let v = Value::from("hello");
        assert!(!v.is_null());
        assert_eq!(v.as_str(), Some("hello"));
        assert_eq!(v.to_string(), "hello");
    }

    #[test]
    fn test_value_integer() {
        let v = Value::Integer(42);
        assert_eq!(v.as_i64(), Some(42));
        assert_eq!(v.as_f64(), Some(42.0));
        assert_eq!(v.to_string(), "42");
    }

    #[test]
    fn test_value_number() {
        let v = Value::Number(OracleNumber::new("123"));
        assert_eq!(v.as_i64(), Some(123));
        assert_eq!(v.to_string(), "123");
    }

    #[test]
    fn test_value_float() {
        let v = Value::Float(std::f64::consts::PI);
        assert!((v.as_f64().unwrap() - std::f64::consts::PI).abs() < 0.001);
        assert_eq!(v.as_i64(), Some(3));
    }

    #[test]
    fn test_value_boolean() {
        assert_eq!(Value::Boolean(true).as_bool(), Some(true));
        assert_eq!(Value::Boolean(false).as_bool(), Some(false));
    }

    #[test]
    fn test_value_display() {
        assert_eq!(Value::Null.to_string(), "NULL");
        assert_eq!(Value::Float(12.69).to_string(), "12.69");
        assert_eq!(Value::Boolean(true).to_string(), "true");
        assert_eq!(Value::from(vec![1u8, 2, 3]).to_string(), "<3 bytes>");
    }
}
