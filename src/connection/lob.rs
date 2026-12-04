//! LOB and BFILE operations.

use bytes::Bytes;

use crate::constants::OracleType;
use crate::error::{Error, Result};
use crate::messages::LobOpMessage;
use crate::protocol::response::{parse_lob, LobResponse, LobResponseShape};
use crate::types::{LobData, LobLocator};

use super::Connection;

/// Length of the locator returned by CREATE_TEMP
const TEMP_LOCATOR_LEN: usize = 40;

impl Connection {
    /// Run one LOB operation.
    async fn lob_call(&self, msg: LobOpMessage<'_>, shape: LobResponseShape) -> Result<LobResponse> {
        let mut inner = self.lock_ready().await?;
        let result = inner
            .call(
                |t, seq| {
                    let mut msg = msg;
                    msg.set_sequence_number(seq);
                    msg.build_request(&t.capabilities, t.large_sdu)
                },
                |payload, ttc| parse_lob(payload, ttc, shape),
            )
            .await;
        self.track(result)
    }

    /// Read a whole LOB.
    ///
    /// # Errors
    ///
    /// Returns the Oracle error if the read fails, or an error if the
    /// connection is unusable.
    pub async fn read_lob(&self, locator: &LobLocator) -> Result<LobData> {
        self.read_lob_range(locator, 1, locator.size()).await
    }

    /// Read `amount` characters (CLOB) or bytes (BLOB) starting at the
    /// 1-based `offset`.
    ///
    /// # Errors
    ///
    /// Returns the Oracle error if the read fails, or an error if the
    /// connection is unusable.
    pub async fn read_lob_range(&self, locator: &LobLocator, offset: u64, amount: u64) -> Result<LobData> {
        let shape = LobResponseShape {
            locator_len: locator.locator_bytes().len(),
            send_amount: true,
            ..LobResponseShape::default()
        };
        let response = self.lob_call(LobOpMessage::new_read(locator, offset, amount), shape).await?;
        Ok(decode_lob_data(locator, response.data.unwrap_or_default()))
    }

    /// Read a whole CLOB as a string.
    ///
    /// # Errors
    ///
    /// Returns an error if `locator` is not a CLOB or the read fails.
    pub async fn read_clob(&self, locator: &LobLocator) -> Result<String> {
        if locator.is_blob() || locator.is_bfile() {
            return Err(Error::Protocol(
                "cannot read a BLOB/BFILE as a string, use read_blob instead".to_string(),
            ));
        }
        match self.read_lob(locator).await? {
            LobData::String(s) => Ok(s),
            LobData::Bytes(_) => Err(Error::Protocol("unexpected bytes from CLOB read".to_string())),
        }
    }

    /// Read a whole BLOB (or BFILE) as bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if `locator` is a CLOB or the read fails.
    pub async fn read_blob(&self, locator: &LobLocator) -> Result<Bytes> {
        if locator.is_clob() {
            return Err(Error::Protocol(
                "cannot read a CLOB as bytes, use read_clob instead".to_string(),
            ));
        }
        match self.read_lob(locator).await? {
            LobData::Bytes(b) => Ok(b),
            LobData::String(_) => Err(Error::Protocol("unexpected string from BLOB read".to_string())),
        }
    }

    /// Read a LOB in chunks of `chunk_size` (0 = the LOB's own chunk size,
    /// at least 8 KiB), passing each chunk to `callback`.
    ///
    /// # Errors
    ///
    /// Returns the first error from a read or from `callback`.
    pub async fn read_lob_chunked<F, Fut>(&self, locator: &LobLocator, chunk_size: u64, mut callback: F) -> Result<()>
    where
        F: FnMut(LobData) -> Fut,
        Fut: std::future::Future<Output = Result<()>>,
    {
        let total = locator.size();
        if total == 0 {
            return Ok(());
        }
        let chunk_size = if chunk_size == 0 {
            u64::from(self.lob_chunk_size(locator).await?.max(8192))
        } else {
            chunk_size
        };
        let mut offset = 1u64;
        while offset <= total {
            let amount = (total - offset + 1).min(chunk_size);
            callback(self.read_lob_range(locator, offset, amount).await?).await?;
            offset += amount;
        }
        Ok(())
    }

    /// The LOB's chunk size.
    ///
    /// # Errors
    ///
    /// Returns the Oracle error if the call fails.
    pub async fn lob_chunk_size(&self, locator: &LobLocator) -> Result<u32> {
        let amount = self.lob_amount(LobOpMessage::new_get_chunk_size(locator), locator).await?;
        Ok(u32::try_from(amount).unwrap_or(u32::MAX))
    }

    /// The LOB's length in characters (CLOB) or bytes (BLOB).
    ///
    /// # Errors
    ///
    /// Returns the Oracle error if the call fails.
    pub async fn lob_length(&self, locator: &LobLocator) -> Result<u64> {
        self.lob_amount(LobOpMessage::new_get_length(locator), locator).await
    }

    async fn lob_amount(&self, msg: LobOpMessage<'_>, locator: &LobLocator) -> Result<u64> {
        let shape = LobResponseShape {
            locator_len: locator.locator_bytes().len(),
            send_amount: true,
            ..LobResponseShape::default()
        };
        Ok(self.lob_call(msg, shape).await?.amount)
    }

    /// Write `data` at the 1-based `offset`. CLOB data must be UTF-8.
    ///
    /// # Errors
    ///
    /// Returns the Oracle error if the write fails.
    pub async fn write_lob(&self, locator: &LobLocator, offset: u64, data: &[u8]) -> Result<()> {
        let utf16;
        let data = if locator.is_clob() && locator.uses_var_length_charset() {
            let text = std::str::from_utf8(data)
                .map_err(|e| Error::DataConversionError(format!("CLOB data is not UTF-8: {e}")))?;
            utf16 = text.encode_utf16().flat_map(u16::to_be_bytes).collect::<Vec<u8>>();
            &utf16[..]
        } else {
            data
        };
        let shape = LobResponseShape {
            locator_len: locator.locator_bytes().len(),
            ..LobResponseShape::default()
        };
        self.lob_call(LobOpMessage::new_write(locator, offset, data), shape).await.map(drop)
    }

    /// Write text to a CLOB at the 1-based `offset`.
    ///
    /// # Errors
    ///
    /// Returns an error if `locator` is not a CLOB or the write fails.
    pub async fn write_clob(&self, locator: &LobLocator, offset: u64, text: &str) -> Result<()> {
        if locator.is_blob() || locator.is_bfile() {
            return Err(Error::Protocol(
                "cannot write a string to a BLOB/BFILE, use write_blob instead".to_string(),
            ));
        }
        self.write_lob(locator, offset, text.as_bytes()).await
    }

    /// Write bytes to a BLOB at the 1-based `offset`.
    ///
    /// # Errors
    ///
    /// Returns an error if `locator` is a CLOB or the write fails.
    pub async fn write_blob(&self, locator: &LobLocator, offset: u64, data: &[u8]) -> Result<()> {
        if locator.is_clob() {
            return Err(Error::Protocol(
                "cannot write bytes to a CLOB, use write_clob instead".to_string(),
            ));
        }
        self.write_lob(locator, offset, data).await
    }

    /// Truncate a LOB to `new_size`.
    ///
    /// # Errors
    ///
    /// Returns the Oracle error if the call fails.
    pub async fn lob_trim(&self, locator: &LobLocator, new_size: u64) -> Result<()> {
        self.lob_amount(LobOpMessage::new_trim(locator, new_size), locator).await.map(drop)
    }

    /// Create a temporary CLOB or BLOB.
    ///
    /// # Errors
    ///
    /// Returns an error if `oracle_type` is not CLOB or BLOB, or the call fails.
    pub async fn create_temp_lob(&self, oracle_type: OracleType) -> Result<LobLocator> {
        if !matches!(oracle_type, OracleType::Clob | OracleType::Blob) {
            return Err(Error::Protocol(format!(
                "create_temp_lob: invalid type {oracle_type:?}, must be Clob or Blob"
            )));
        }
        let shape = LobResponseShape {
            locator_len: TEMP_LOCATOR_LEN,
            create_temp: true,
            send_amount: true,
            ..LobResponseShape::default()
        };
        let response = self.lob_call(LobOpMessage::new_create_temp(oracle_type), shape).await?;
        let locator = response
            .locator
            .ok_or_else(|| Error::Protocol("CREATE_TEMP response did not contain a locator".to_string()))?;
        Ok(LobLocator::new(locator, 0, 0, oracle_type, 1))
    }

    async fn bfile_call(&self, locator: &LobLocator, msg: LobOpMessage<'_>, send_amount: bool, bool_flag: bool) -> Result<LobResponse> {
        if !locator.is_bfile() {
            return Err(Error::Protocol("BFILE operation on a non-BFILE locator".to_string()));
        }
        let shape = LobResponseShape {
            locator_len: locator.locator_bytes().len(),
            send_amount,
            bool_flag,
            ..LobResponseShape::default()
        };
        self.lob_call(msg, shape).await
    }

    /// Whether the BFILE's file exists.
    ///
    /// # Errors
    ///
    /// Returns an error if `locator` is not a BFILE or the call fails.
    pub async fn bfile_exists(&self, locator: &LobLocator) -> Result<bool> {
        Ok(self.bfile_call(locator, LobOpMessage::new_file_exists(locator), false, true).await?.flag)
    }

    /// Open a BFILE for reading.
    ///
    /// # Errors
    ///
    /// Returns an error if `locator` is not a BFILE or the call fails.
    pub async fn bfile_open(&self, locator: &LobLocator) -> Result<()> {
        self.bfile_call(locator, LobOpMessage::new_file_open(locator), true, false).await.map(drop)
    }

    /// Close a BFILE.
    ///
    /// # Errors
    ///
    /// Returns an error if `locator` is not a BFILE or the call fails.
    pub async fn bfile_close(&self, locator: &LobLocator) -> Result<()> {
        self.bfile_call(locator, LobOpMessage::new_file_close(locator), false, false).await.map(drop)
    }

    /// Whether a BFILE is open.
    ///
    /// # Errors
    ///
    /// Returns an error if `locator` is not a BFILE or the call fails.
    pub async fn bfile_is_open(&self, locator: &LobLocator) -> Result<bool> {
        Ok(self.bfile_call(locator, LobOpMessage::new_file_is_open(locator), false, true).await?.flag)
    }

    /// Read a whole BFILE, opening (and afterwards closing) it if needed.
    ///
    /// # Errors
    ///
    /// Returns an error if `locator` is not a BFILE or a call fails.
    pub async fn read_bfile(&self, locator: &LobLocator) -> Result<Bytes> {
        if !locator.is_bfile() {
            return Err(Error::Protocol("read_bfile called on a non-BFILE locator".to_string()));
        }
        let opened = if self.bfile_is_open(locator).await? {
            false
        } else {
            self.bfile_open(locator).await?;
            true
        };
        let result = self.read_blob(locator).await;
        if opened {
            let close = self.bfile_close(locator).await;
            if result.is_ok() {
                close?;
            }
        }
        result
    }
}

/// Convert raw LOB bytes to text (CLOB) or bytes (BLOB / BFILE).
fn decode_lob_data(locator: &LobLocator, data: Bytes) -> LobData {
    if locator.is_blob() || locator.is_bfile() {
        LobData::Bytes(data)
    } else if locator.uses_var_length_charset() {
        let units: Vec<u16> = data
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        LobData::String(String::from_utf16_lossy(&units))
    } else {
        LobData::String(String::from_utf8_lossy(&data).into_owned())
    }
}
