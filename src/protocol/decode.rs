//! Decoding of column values in row data (message type 7).
//!
//! Text and binary values are slices of the packet buffer: decoding a row does
//! not allocate per string column.

use crate::buffer::ReadBuffer;
use crate::constants::OracleType;
use crate::dbobject::{CollectionType, DbObject, DbObjectType};
use crate::error::Result;
use crate::row::Row;
use crate::statement::ColumnInfo;
use crate::types::{
    decode_binary_double, decode_binary_float, decode_collection, decode_oracle_date,
    decode_oracle_number, decode_oracle_timestamp, decode_vector, LobLocator, LobValue,
    OracleString, OsonDecoder, RefCursor,
};
use crate::value::Value;

use super::describe::parse_describe_info;

/// Decodes rows for one result set, handling the duplicate-column bit vector.
pub(crate) struct RowDecoder {
    names: std::sync::Arc<[String]>,
    ttc_field_version: u8,
    /// Bit vector for the next row: bit set = value sent, clear = copy from previous row.
    bit_vector: Option<bytes::Bytes>,
}

impl RowDecoder {
    /// Create a decoder for rows with the given columns.
    ///
    /// Column names are collected once and shared by every decoded row.
    pub(crate) fn new(columns: &[ColumnInfo], ttc_field_version: u8) -> Self {
        Self {
            names: columns.iter().map(|c| c.name.clone()).collect(),
            ttc_field_version,
            bit_vector: None,
        }
    }

    /// Read a BitVector message (type 21) body.
    pub(crate) fn read_bit_vector(&mut self, buf: &mut ReadBuffer) -> Result<()> {
        buf.read_ub2()?; // number of columns sent
        let num_bytes = self.names.len().div_ceil(8);
        if num_bytes > 0 {
            self.bit_vector = Some(buf.read_bytes_owned(num_bytes)?);
        }
        Ok(())
    }

    fn is_duplicate(&self, index: usize) -> bool {
        self.bit_vector
            .as_ref()
            .and_then(|bv| bv.get(index / 8))
            .is_some_and(|byte| byte & (1 << (index % 8)) == 0)
    }

    /// Decode one row. `previous` supplies values for duplicate columns.
    pub(crate) fn decode_row(
        &mut self,
        buf: &mut ReadBuffer,
        columns: &[ColumnInfo],
        previous: Option<&Row>,
    ) -> Result<Row> {
        let mut values = Vec::with_capacity(columns.len());
        for (index, column) in columns.iter().enumerate() {
            let value = if self.is_duplicate(index) {
                previous
                    .and_then(|row| row.value(index))
                    .cloned()
                    .unwrap_or(Value::Null)
            } else {
                decode_column(buf, column, self.ttc_field_version)?
            };
            values.push(value);
        }
        self.bit_vector = None;
        Ok(Row::with_names(values, self.names.clone()))
    }
}

/// Decode a single column value.
pub(crate) fn decode_column(
    buf: &mut ReadBuffer,
    col: &ColumnInfo,
    ttc_field_version: u8,
) -> Result<Value> {
    if col.is_lob() {
        return decode_lob(buf, col);
    }
    match col.oracle_type {
        OracleType::Cursor => return decode_cursor(buf, ttc_field_version),
        OracleType::Object => return decode_object(buf, col),
        _ => {}
    }

    let Some(bytes) = buf.read_bytes_with_length_shared()? else {
        return Ok(Value::Null);
    };
    if bytes.is_empty() {
        return Ok(Value::Null);
    }

    Ok(match col.oracle_type {
        OracleType::Number | OracleType::BinaryInteger => {
            Value::Number(decode_oracle_number(&bytes)?)
        }
        OracleType::Raw | OracleType::LongRaw => Value::Bytes(bytes),
        OracleType::Date => Value::Date(decode_oracle_date(&bytes)?),
        OracleType::Timestamp | OracleType::TimestampLtz | OracleType::TimestampTz => {
            Value::Timestamp(decode_oracle_timestamp(&bytes)?)
        }
        OracleType::BinaryFloat if bytes.len() >= 4 => {
            Value::Float(f64::from(decode_binary_float(&bytes)))
        }
        OracleType::BinaryDouble if bytes.len() >= 8 => Value::Float(decode_binary_double(&bytes)),
        OracleType::Boolean => Value::Boolean(bytes.last().copied() == Some(1)),
        // VARCHAR2, CHAR, LONG, ROWID text and anything else: text.
        _ => Value::String(OracleString::from_utf8_lossy(bytes)),
    })
}

/// REF CURSOR: length byte, describe info, cursor id.
fn decode_cursor(buf: &mut ReadBuffer, ttc_field_version: u8) -> Result<Value> {
    buf.read_u8()?;
    let columns = parse_describe_info(buf, ttc_field_version)?;
    let cursor_id = buf.read_ub2()?;
    Ok(Value::Cursor(RefCursor::new(cursor_id, columns)))
}

/// Object / collection value (python-oracledb `read_dbobject`).
fn decode_object(buf: &mut ReadBuffer, col: &ColumnInfo) -> Result<Value> {
    let toid_len = buf.read_ub4()? as usize;
    buf.skip(toid_len)?; // type OID
    let oid_len = buf.read_ub4()? as usize;
    buf.skip(oid_len)?; // object OID
    if buf.read_ub4()? > 0 {
        buf.skip_raw_bytes_chunked()?; // snapshot
    }
    buf.read_ub2()?; // version
    let data_len = buf.read_ub4()?;
    buf.read_ub2()?; // flags
    if data_len == 0 {
        return Ok(Value::Null);
    }

    let data = match buf.read_bytes_with_length_shared()? {
        Some(d) if !d.is_empty() => d,
        _ => return Ok(Value::Null),
    };

    let type_name = col.type_name.clone().unwrap_or_else(|| "UNKNOWN".to_string());
    let is_collection = data[0] & 0x08 != 0;
    if !is_collection {
        let mut obj = DbObject::new(&type_name);
        obj.set("_raw_data", Value::Bytes(data));
        return Ok(Value::Collection(obj));
    }

    let element_type = col.element_type.unwrap_or(OracleType::Varchar);
    let obj_type = DbObjectType::collection(
        col.type_schema.clone().unwrap_or_default(),
        &type_name,
        CollectionType::Varray,
        element_type,
    );
    match decode_collection(&obj_type, &data) {
        Ok(collection) => Ok(Value::Collection(collection)),
        Err(e) => {
            tracing::warn!("failed to decode collection: {e}");
            Ok(Value::Bytes(data))
        }
    }
}

/// LOB-like columns: CLOB/BLOB/BFILE locators, JSON (OSON) and VECTOR.
fn decode_lob(buf: &mut ReadBuffer, col: &ColumnInfo) -> Result<Value> {
    let is_json = col.oracle_type == OracleType::Json || col.is_json;
    let is_vector = col.oracle_type == OracleType::Vector;

    if buf.read_ub4()? == 0 {
        return Ok(if is_json {
            Value::Json(serde_json::Value::Null)
        } else if is_vector {
            Value::Null
        } else {
            Value::Lob(LobValue::Null)
        });
    }

    let (size, chunk_size) = if col.oracle_type == OracleType::Bfile {
        (0, 0)
    } else {
        (buf.read_ub8()?, buf.read_ub4()?)
    };
    let data = buf.read_bytes_with_length_shared()?.filter(|d| !d.is_empty());

    if is_json {
        buf.read_bytes_with_length_shared()?; // locator
        return Ok(match data {
            Some(d) => match OsonDecoder::decode(d) {
                Ok(json) => Value::Json(json),
                Err(e) => {
                    tracing::warn!("failed to decode OSON: {e}");
                    Value::Json(serde_json::Value::Null)
                }
            },
            None => Value::Json(serde_json::Value::Null),
        });
    }

    if is_vector {
        buf.read_bytes_with_length_shared()?; // locator
        return Ok(match data {
            Some(d) => match decode_vector(&d) {
                Ok(v) => Value::Vector(v),
                Err(e) => {
                    tracing::warn!("failed to decode VECTOR: {e}");
                    Value::Null
                }
            },
            None => Value::Null,
        });
    }

    Ok(match data {
        Some(locator) => Value::Lob(LobValue::locator(LobLocator::new(
            locator,
            size,
            chunk_size,
            col.oracle_type,
            col.csfrm,
        ))),
        None => Value::Lob(LobValue::Empty),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use bytes::Bytes;

    fn col(t: OracleType) -> ColumnInfo {
        ColumnInfo::new("C", t)
    }

    #[test]
    fn string_is_zero_copy() {
        let packet = Bytes::from_static(&[5, b'h', b'e', b'l', b'l', b'o']);
        let mut buf = ReadBuffer::new(packet.clone());
        let v = decode_column(&mut buf, &col(OracleType::Varchar), 0).unwrap();
        let s = v.as_str().unwrap();
        assert_eq!(s, "hello");
        assert_eq!(s.as_ptr(), packet[1..].as_ptr());
    }

    #[test]
    fn number_and_null() {
        let mut buf = ReadBuffer::from_slice(&[3, 0xc2, 0x02, 0x18, 0xff]);
        let n = decode_column(&mut buf, &col(OracleType::Number), 0).unwrap();
        assert_eq!(n.as_i64(), Some(123));
        let null = decode_column(&mut buf, &col(OracleType::Varchar), 0).unwrap();
        assert!(null.is_null());
    }

    #[test]
    fn binary_double() {
        let mut data = vec![8u8];
        data.extend_from_slice(&crate::types::encode_binary_double(2.5));
        let mut buf = ReadBuffer::from_slice(&data);
        let v = decode_column(&mut buf, &col(OracleType::BinaryDouble), 0).unwrap();
        assert_eq!(v.as_f64(), Some(2.5));
    }

    #[test]
    fn bit_vector_copies_previous() {
        let columns = vec![col(OracleType::Number), col(OracleType::Number)];
        let mut decoder = RowDecoder::new(&columns, 0);
        let mut buf = ReadBuffer::from_slice(&[2, 0xc1, 0x02, 2, 0xc1, 0x03]);
        let first = decoder.decode_row(&mut buf, &columns, None).unwrap();
        // bit vector 0b01: column 0 sent, column 1 duplicate
        let mut bv = ReadBuffer::from_slice(&[1, 2, 0b01]);
        decoder.read_bit_vector(&mut bv).unwrap();
        let mut buf = ReadBuffer::from_slice(&[2, 0xc1, 0x04]);
        let second = decoder.decode_row(&mut buf, &columns, Some(&first)).unwrap();
        assert_eq!(second.get_i64(0), Some(3));
        assert_eq!(second.get_i64(1), Some(2));
    }
}
