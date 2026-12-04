//! Parsers for complete server responses.
//!
//! Every parser takes the DATA payload of a response (starting with the 2-byte
//! data flags) and is a pure function of it. If a parser runs out of bytes
//! before it has seen the message that ends the call, it returns
//! [`incomplete`], and the transport reads another packet and parses again.
//! This is what makes responses that span several packets work.

use bytes::Bytes;

use crate::buffer::ReadBuffer;
use crate::constants::BindDirection;
use crate::error::{Error, Result};
use crate::implicit::{ImplicitResult, ImplicitResults};
use crate::row::Row;
use crate::statement::{BindParam, ColumnInfo};
use crate::value::Value;

use super::decode::RowDecoder;
use super::describe::parse_describe_info;
use super::error_info::ErrorInfo;

pub(crate) mod msg {
    pub const ERROR: u8 = 4;
    pub const ROW_HEADER: u8 = 6;
    pub const ROW_DATA: u8 = 7;
    pub const PARAMETER: u8 = 8;
    pub const STATUS: u8 = 9;
    pub const IO_VECTOR: u8 = 11;
    pub const LOB_DATA: u8 = 14;
    pub const DESCRIBE_INFO: u8 = 16;
    pub const FLUSH_OUT_BINDS: u8 = 19;
    pub const BIT_VECTOR: u8 = 21;
    pub const IMPLICIT_RESULTSET: u8 = 27;
    pub const END_OF_RESPONSE: u8 = 29;
}

/// The error that signals "the response continues in the next packet".
pub(crate) fn incomplete() -> Error {
    Error::BufferUnderflow {
        needed: 1,
        available: 0,
    }
}

/// Open a payload for parsing, skipping the data flags.
fn open(payload: Bytes) -> Result<ReadBuffer> {
    let mut buf = ReadBuffer::new(payload);
    buf.skip(2)?;
    Ok(buf)
}

/// Rows and metadata from an execute or fetch.
#[derive(Debug, Default)]
pub(crate) struct QueryResponse {
    pub columns: Vec<ColumnInfo>,
    pub rows: Vec<Row>,
    pub cursor_id: u16,
    pub row_count: u64,
    /// `false` once the server reported ORA-01403 (no more rows)
    pub more_rows: bool,
}

/// Parse the response to an execute (query) or fetch.
///
/// `known_columns` are used when the server does not send describe info
/// (re-executes and fetches); `previous_row` supplies values for duplicate
/// columns at the start of a fetch.
pub(crate) fn parse_query(
    payload: Bytes,
    ttc_field_version: u8,
    known_columns: &[ColumnInfo],
    previous_row: Option<&Row>,
) -> Result<QueryResponse> {
    let mut buf = open(payload)?;
    let mut columns = known_columns.to_vec();
    let mut decoder = RowDecoder::new(&columns, ttc_field_version);
    let mut rows: Vec<Row> = Vec::new();
    let mut response = QueryResponse {
        more_rows: true,
        ..QueryResponse::default()
    };

    while buf.remaining() > 0 {
        match buf.read_u8()? {
            msg::DESCRIBE_INFO => {
                buf.skip_raw_bytes_chunked()?;
                columns = parse_describe_info(&mut buf, ttc_field_version)?;
                decoder = RowDecoder::new(&columns, ttc_field_version);
            }
            msg::ROW_HEADER => skip_row_header(&mut buf)?,
            msg::BIT_VECTOR => decoder.read_bit_vector(&mut buf)?,
            msg::ROW_DATA => {
                let previous = rows.last().or(previous_row);
                let row = decoder.decode_row(&mut buf, &columns, previous)?;
                rows.push(row);
            }
            msg::PARAMETER => {
                parse_return_parameters(&mut buf, false)?;
            }
            msg::STATUS => {
                buf.read_ub4()?;
                buf.read_ub2()?;
            }
            msg::ERROR => {
                let info = ErrorInfo::parse(&mut buf, ttc_field_version)?;
                info.check(true)?;
                response.cursor_id = info.cursor_id;
                response.row_count = info.row_count;
                response.more_rows = !info.is_no_data_found();
                response.columns = columns;
                response.rows = rows;
                return Ok(response);
            }
            msg::END_OF_RESPONSE => {
                response.columns = columns;
                response.rows = rows;
                return Ok(response);
            }
            other => {
                return Err(Error::Protocol(format!(
                    "unexpected message type {other} in query response"
                )))
            }
        }
    }
    Err(incomplete())
}

/// Result of a DML / DDL / batch execution.
#[derive(Debug, Default)]
pub(crate) struct DmlResponse {
    pub cursor_id: u16,
    pub rows_affected: u64,
    pub row_counts: Option<Vec<u64>>,
}

/// Parse the response to a non-query execution.
pub(crate) fn parse_dml(
    payload: Bytes,
    ttc_field_version: u8,
    want_row_counts: bool,
) -> Result<DmlResponse> {
    let mut buf = open(payload)?;
    let mut response = DmlResponse::default();
    let mut done = false;

    while buf.remaining() > 0 {
        match buf.read_u8()? {
            msg::ERROR => {
                let info = ErrorInfo::parse(&mut buf, ttc_field_version)?;
                info.check(true)?;
                response.cursor_id = info.cursor_id;
                response.rows_affected = info.row_count;
                done = true;
            }
            msg::PARAMETER => {
                if let Some(counts) = parse_return_parameters(&mut buf, want_row_counts)? {
                    response.row_counts = Some(counts);
                }
            }
            msg::STATUS => {
                buf.read_ub4()?;
                buf.read_ub2()?;
            }
            msg::BIT_VECTOR => {
                buf.read_ub2()?;
                if buf.remaining() > 0 {
                    buf.read_u8()?;
                }
            }
            msg::END_OF_RESPONSE => return Ok(response),
            other => {
                return Err(Error::Protocol(format!(
                    "unexpected message type {other} in DML response"
                )))
            }
        }
    }
    if done {
        Ok(response)
    } else {
        Err(incomplete())
    }
}

/// Values returned by a PL/SQL block.
#[derive(Debug, Default)]
pub(crate) struct PlsqlResponse {
    pub out_values: Vec<Value>,
    pub row_count: u64,
    pub cursor_id: Option<u16>,
    pub implicit_results: ImplicitResults,
}

/// Parse the response to a PL/SQL execution with OUT binds.
pub(crate) fn parse_plsql(
    payload: Bytes,
    ttc_field_version: u8,
    params: &[BindParam],
) -> Result<PlsqlResponse> {
    let mut buf = open(payload)?;
    let mut response = PlsqlResponse::default();
    let mut out_columns: Vec<ColumnInfo> = Vec::new();

    while buf.remaining() > 0 {
        match buf.read_u8()? {
            msg::IO_VECTOR => out_columns = parse_io_vector(&mut buf, params)?,
            msg::ROW_HEADER => skip_row_header(&mut buf)?,
            msg::ROW_DATA => {
                if out_columns.is_empty() {
                    return Err(Error::Protocol(
                        "OUT bind data received before the I/O vector".to_string(),
                    ));
                }
                let mut decoder = RowDecoder::new(&out_columns, ttc_field_version);
                let row = decoder.decode_row(&mut buf, &out_columns, None)?;
                for value in row.into_values() {
                    if let Value::Cursor(cursor) = &value {
                        if response.cursor_id.is_none() && cursor.cursor_id() != 0 {
                            response.cursor_id = Some(cursor.cursor_id());
                        }
                    }
                    response.out_values.push(value);
                }
            }
            msg::DESCRIBE_INFO => {
                buf.skip_raw_bytes_chunked()?;
                parse_describe_info(&mut buf, ttc_field_version)?;
            }
            msg::FLUSH_OUT_BINDS => {}
            msg::ERROR => {
                let info = ErrorInfo::parse(&mut buf, ttc_field_version)?;
                info.check(false)?;
                response.row_count = info.row_count;
                return Ok(response);
            }
            msg::PARAMETER => {
                parse_return_parameters(&mut buf, false)?;
            }
            msg::STATUS => {
                buf.read_ub4()?;
                buf.read_ub2()?;
            }
            msg::IMPLICIT_RESULTSET => {
                response.implicit_results = parse_implicit_results(&mut buf, ttc_field_version)?;
            }
            msg::END_OF_RESPONSE => return Ok(response),
            other => {
                return Err(Error::Protocol(format!(
                    "unexpected message type {other} in PL/SQL response"
                )))
            }
        }
    }
    Err(incomplete())
}

/// Parse the response to a call that returns nothing but its status
/// (commit, rollback, ping, logoff).
pub(crate) fn parse_status(payload: Bytes, ttc_field_version: u8) -> Result<()> {
    let mut buf = open(payload)?;
    let mut done = false;
    while buf.remaining() > 0 {
        match buf.read_u8()? {
            msg::ERROR => {
                ErrorInfo::parse(&mut buf, ttc_field_version)?.check(false)?;
                done = true;
            }
            msg::STATUS => {
                buf.read_ub4()?;
                buf.read_ub2()?;
                done = true;
            }
            msg::PARAMETER => {
                parse_return_parameters(&mut buf, false)?;
            }
            msg::END_OF_RESPONSE => return Ok(()),
            other => {
                return Err(Error::Protocol(format!(
                    "unexpected message type {other} in status response"
                )))
            }
        }
    }
    if done {
        Ok(())
    } else {
        Err(incomplete())
    }
}

/// Parse an error packet received after a BREAK/RESET exchange. Always `Err`.
pub(crate) fn parse_error_packet(payload: Bytes, ttc_field_version: u8) -> Error {
    let result = (|| -> Result<Error> {
        let mut buf = open(payload)?;
        while buf.remaining() > 0 {
            match buf.read_u8()? {
                msg::ERROR => {
                    let info = ErrorInfo::parse(&mut buf, ttc_field_version)?;
                    return Ok(if info.code == 0 {
                        Error::Protocol("server interrupted the call without an error".into())
                    } else {
                        info.to_error()
                    });
                }
                msg::STATUS => {
                    buf.read_ub4()?;
                    buf.read_ub2()?;
                }
                msg::PARAMETER => {
                    parse_return_parameters(&mut buf, false)?;
                }
                other => {
                    return Ok(Error::Protocol(format!(
                        "expected an error message after reset, got message type {other}"
                    )))
                }
            }
        }
        Err(incomplete())
    })();
    match result {
        Ok(e) | Err(e) => e,
    }
}

/// The parts of a LOB operation response.
#[derive(Debug, Default)]
pub(crate) struct LobResponse {
    pub data: Option<Bytes>,
    pub locator: Option<Bytes>,
    pub amount: u64,
    pub flag: bool,
}

/// What to expect in the PARAMETER message of a LOB operation response.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct LobResponseShape {
    /// Length of the locator echoed back
    pub locator_len: usize,
    /// CREATE_TEMP also returns a character set id
    pub create_temp: bool,
    /// The request asked for an amount back
    pub send_amount: bool,
    /// The operation returns a boolean (exists / is open)
    pub bool_flag: bool,
}

/// Parse the response to a LOB operation (python-oracledb `LobOpMessage`).
pub(crate) fn parse_lob(
    payload: Bytes,
    ttc_field_version: u8,
    shape: LobResponseShape,
) -> Result<LobResponse> {
    let mut buf = open(payload)?;
    let mut response = LobResponse::default();
    while buf.remaining() > 0 {
        match buf.read_u8()? {
            msg::LOB_DATA => response.data = Some(buf.read_raw_bytes_chunked_shared()?),
            msg::PARAMETER => {
                response.locator = Some(buf.read_bytes_owned(shape.locator_len)?);
                if shape.create_temp {
                    buf.skip_ub2()?; // character set
                    buf.skip(3)?; // trailing flags and amount
                } else if shape.send_amount {
                    response.amount = buf.read_ub8()?;
                }
                if shape.bool_flag {
                    response.flag = buf.read_u8()? > 0;
                }
            }
            msg::STATUS => {
                buf.read_ub4()?;
                buf.read_ub2()?;
            }
            msg::ERROR => {
                ErrorInfo::parse(&mut buf, ttc_field_version)?.check(false)?;
                return Ok(response);
            }
            msg::END_OF_RESPONSE => return Ok(response),
            other => {
                return Err(Error::Protocol(format!(
                    "unexpected message type {other} in LOB response"
                )))
            }
        }
    }
    Err(incomplete())
}

/// Row header (message 6). Its bit vector duplicates the BitVector message, so
/// it is skipped.
fn skip_row_header(buf: &mut ReadBuffer) -> Result<()> {
    buf.skip_ub1()?; // flags
    buf.skip_ub2()?; // num requests
    buf.skip_ub4()?; // iteration number
    buf.skip_ub4()?; // num iters
    buf.skip_ub2()?; // buffer length
    let num_bytes = buf.read_ub4()? as usize;
    if num_bytes > 0 {
        buf.skip_ub1()?;
        buf.skip(num_bytes)?;
    }
    if buf.read_ub4()? > 0 {
        buf.skip_raw_bytes_chunked()?; // rxhrid
    }
    Ok(())
}

/// Return parameters (message 8). Returns the array DML row counts if requested.
fn parse_return_parameters(buf: &mut ReadBuffer, want_row_counts: bool) -> Result<Option<Vec<u64>>> {
    let num_params = buf.read_ub2()?;
    for _ in 0..num_params {
        buf.skip_ub4()?;
    }
    let al8txl = buf.read_ub2()?;
    buf.skip(usize::from(al8txl))?;
    let num_pairs = buf.read_ub2()?;
    for _ in 0..num_pairs {
        buf.read_bytes_with_length_shared()?; // text value
        buf.read_bytes_with_length_shared()?; // binary value
        buf.skip_ub2()?; // keyword
    }
    let registration = buf.read_ub2()?;
    buf.skip(usize::from(registration))?;

    if want_row_counts && buf.remaining() >= 4 {
        let num_rows = buf.read_ub4()? as usize;
        let mut counts = Vec::with_capacity(num_rows.min(buf.remaining()));
        for _ in 0..num_rows {
            counts.push(buf.read_ub8()?);
        }
        return Ok(Some(counts));
    }
    Ok(None)
}

/// I/O vector (message 11): which binds are OUT, as columns to decode them with.
fn parse_io_vector(buf: &mut ReadBuffer, params: &[BindParam]) -> Result<Vec<ColumnInfo>> {
    buf.skip(1)?; // flag
    let num_requests = u64::from(buf.read_ub2()?);
    let num_iters = u64::from(buf.read_ub4()?);
    // Server-controlled: compute in u64 so it cannot overflow.
    let num_binds = num_iters * 256 + num_requests;
    buf.read_ub4()?; // num iters this time
    buf.read_ub2()?; // uac buffer length
    let bit_vector_len = buf.read_ub2()? as usize;
    buf.skip(bit_vector_len)?;
    if buf.read_ub4()? > 0 {
        buf.skip_raw_bytes_chunked()?; // rowid
    }

    let count = usize::try_from(num_binds).unwrap_or(usize::MAX).min(params.len());
    let mut out_columns = Vec::new();
    for (i, param) in params.iter().enumerate().take(count) {
        let dir = BindDirection::try_from(buf.read_u8()?).unwrap_or(BindDirection::Input);
        if dir == BindDirection::Input {
            continue;
        }
        let mut col = ColumnInfo::new(format!("OUT_{i}"), param.oracle_type);
        col.buffer_size = param.buffer_size;
        col.data_size = param.buffer_size;
        if let Some(Value::Collection(placeholder)) = &param.value {
            if let Some(Value::Integer(code)) = placeholder.get("_element_type") {
                col.element_type = u8::try_from(*code)
                    .ok()
                    .and_then(|c| crate::constants::OracleType::try_from(c).ok());
            }
        }
        out_columns.push(col);
    }
    Ok(out_columns)
}

/// Implicit result sets (message 27) from `DBMS_SQL.RETURN_RESULT`.
fn parse_implicit_results(buf: &mut ReadBuffer, ttc_field_version: u8) -> Result<ImplicitResults> {
    let num_results = buf.read_ub4()?;
    let mut results = ImplicitResults::new();
    for _ in 0..num_results {
        let num_bytes = buf.read_u8()?;
        buf.skip(usize::from(num_bytes))?;
        let columns = parse_describe_info(buf, ttc_field_version)?;
        let cursor_id = buf.read_ub2()?;
        results.add(ImplicitResult::new(cursor_id, columns, Vec::new()));
    }
    Ok(results)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn truncated_query_is_incomplete() {
        // data flags, then a ROW_HEADER message cut short
        let payload = Bytes::from_static(&[0, 0, msg::ROW_HEADER, 0]);
        let err = parse_query(payload, 24, &[], None).unwrap_err();
        assert!(matches!(err, Error::BufferUnderflow { .. }));
    }

    #[test]
    fn query_without_terminal_message_is_incomplete() {
        let columns = vec![ColumnInfo::new("N", crate::constants::OracleType::Number)];
        // One complete row, but no ERROR message yet: more packets must follow.
        let payload = Bytes::from_static(&[0, 0, msg::ROW_DATA, 2, 0xc1, 0x02]);
        let err = parse_query(payload, 24, &columns, None).unwrap_err();
        assert!(matches!(err, Error::BufferUnderflow { .. }));
    }
}
