//! Piggyback messages
//!
//! A piggyback is a function message written in front of the main function
//! message in the same request. The server processes it but sends no separate
//! response. Following python-oracledb, closed cursors are released this way
//! instead of with a round trip of their own.

use crate::buffer::WriteBuffer;
use crate::capabilities::Capabilities;
use crate::constants::{FunctionCode, MessageType};
use crate::error::{Error, Result};

/// Write a close-cursors piggyback for `cursor_ids`
///
/// Matches python-oracledb's `_write_close_cursors_piggyback`: piggyback
/// header (message type, function code, sequence number, and the token number
/// on 23ai and later), a pointer byte, then the ub4 count and ub4 ids.
///
/// # Errors
///
/// Returns an error if the buffer cannot be written or there are more than
/// `u32::MAX` cursor ids.
pub fn write_close_cursors(
    buf: &mut WriteBuffer,
    cursor_ids: &[u16],
    sequence_number: u8,
    caps: &Capabilities,
) -> Result<()> {
    buf.write_u8(MessageType::Piggyback as u8)?;
    buf.write_u8(FunctionCode::CloseCursors as u8)?;
    buf.write_u8(sequence_number)?;
    // Token number (TTC field version >= 18, i.e. Oracle 23ai)
    if caps.ttc_field_version >= 18 {
        buf.write_ub8(0)?;
    }
    buf.write_u8(1)?; // pointer
    let count = u32::try_from(cursor_ids.len())
        .map_err(|_| Error::Protocol("too many cursors to close".to_string()))?;
    buf.write_ub4(count)?;
    for &cursor_id in cursor_ids {
        buf.write_ub4(u32::from(cursor_id))?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn test_close_cursors_layout() {
        let caps = Capabilities::default();
        let mut buf = WriteBuffer::new();
        write_close_cursors(&mut buf, &[3, 300], 7, &caps).unwrap();
        let bytes = buf.freeze();

        let mut expected = vec![
            MessageType::Piggyback as u8,
            FunctionCode::CloseCursors as u8,
            7,
        ];
        if caps.ttc_field_version >= 18 {
            expected.push(0); // ub8 zero
        }
        // pointer, count = 2, id 3, id 300 (0x012c)
        expected.extend_from_slice(&[1, 1, 2, 1, 3, 2, 0x01, 0x2c]);
        assert_eq!(&bytes[..], &expected[..]);
    }
}
