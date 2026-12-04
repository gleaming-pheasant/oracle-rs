//! The TTC "error info" message (message type 4).
//!
//! Every call ends with this message; it carries the cursor id, row count and,
//! when the call failed, the Oracle error. This is the single parser for it:
//! earlier versions had four diverging copies, some of which mis-parsed the
//! fields added in 21c.

use crate::buffer::ReadBuffer;
use crate::constants::{ccap_value, error_code};
use crate::error::{Error, Result};

/// Flag in [`ErrorInfo::flags`] meaning "more rows are available".
#[allow(dead_code)]
pub(crate) const FLAG_MORE_ROWS: u8 = 0x20;

/// Decoded error-info message.
#[derive(Debug, Clone, Default)]
#[allow(dead_code)] // every field is parsed; not all are used yet
pub(crate) struct ErrorInfo {
    /// End-of-call status flags
    pub call_status: u32,
    /// Cursor id allocated (or used) by the call
    pub cursor_id: u16,
    /// Second flags byte (see [`FLAG_MORE_ROWS`])
    pub flags: u8,
    /// Oracle error number (0 = success)
    pub code: u32,
    /// Rows processed by the call (for DML), or current row (for fetches)
    pub row_count: u64,
    /// Error message text, if `code != 0`
    pub message: Option<String>,
}

impl ErrorInfo {
    /// Parse the body of an error-info message (after the message type byte).
    pub(crate) fn parse(buf: &mut ReadBuffer, ttc_field_version: u8) -> Result<Self> {
        let call_status = buf.read_ub4()?;
        buf.skip_ub2()?; // end to end seq#
        buf.skip_ub4()?; // current row number
        buf.skip_ub2()?; // error number (short form)
        buf.skip_ub2()?; // array elem error
        buf.skip_ub2()?; // array elem error
        let cursor_id = buf.read_ub2()?;
        buf.read_sb2()?; // error position
        buf.skip_ub1()?; // sql type (19c and earlier)
        buf.skip_ub1()?; // fatal?
        buf.skip_ub1()?; // flags
        buf.skip_ub1()?; // user cursor options
        buf.skip_ub1()?; // UPI parameter
        let flags = buf.read_u8()?;
        // rowid: rba, partition id, (skip), block number, slot number
        buf.skip_ub4()?;
        buf.skip_ub2()?;
        buf.skip_ub1()?;
        buf.skip_ub4()?;
        buf.skip_ub2()?;
        buf.skip_ub4()?; // OS error
        buf.skip_ub1()?; // statement number
        buf.skip_ub1()?; // call number
        buf.skip_ub2()?; // padding
        buf.skip_ub4()?; // success iters
        if buf.read_ub4()? > 0 {
            buf.skip_raw_bytes_chunked()?; // oerrdd (logical rowid)
        }

        // batch error codes
        let num_errors = buf.read_ub2()?;
        if num_errors > 0 {
            buf.skip_ub1()?;
            for _ in 0..num_errors {
                buf.skip_ub2()?;
            }
        }
        // batch error row offsets
        let num_offsets = buf.read_ub4()?;
        if num_offsets > 0 {
            buf.skip_ub1()?;
            for _ in 0..num_offsets {
                buf.skip_ub4()?;
            }
        }
        // batch error messages
        let num_messages = buf.read_ub2()?;
        if num_messages > 0 {
            buf.skip_ub1()?;
            for _ in 0..num_messages {
                buf.skip_ub2()?;
                buf.read_bytes_with_length_shared()?;
                buf.skip(2)?;
            }
        }

        let code = buf.read_ub4()?;
        let row_count = buf.read_ub8()?;

        // Fields added in TTC field version 16 (21c).
        if ttc_field_version >= ccap_value::FIELD_VERSION_21_1 {
            buf.skip_ub4()?; // sql type
            buf.skip_ub4()?; // server checksum
        }

        let message = if code == 0 {
            None
        } else {
            buf.read_str_with_length()?
                .map(|s| s.trim().to_string())
        };

        Ok(Self {
            call_status,
            cursor_id,
            flags,
            code,
            row_count,
            message,
        })
    }

    /// `true` for ORA-01403 "no data found", which ends a fetch.
    pub(crate) fn is_no_data_found(&self) -> bool {
        self.code == error_code::NO_DATA_FOUND
    }

    /// Convert a non-zero code into an [`Error::OracleError`].
    pub(crate) fn to_error(&self) -> Error {
        Error::OracleError {
            code: self.code,
            message: self
                .message
                .clone()
                .unwrap_or_else(|| format!("ORA-{:05}", self.code)),
        }
    }

    /// `Err` if the call failed. ORA-01403 is accepted when `allow_no_data` is set.
    pub(crate) fn check(&self, allow_no_data: bool) -> Result<()> {
        if self.code == 0 || (allow_no_data && self.is_no_data_found()) {
            Ok(())
        } else {
            Err(self.to_error())
        }
    }
}
