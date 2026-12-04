//! Column metadata ("describe info", message type 16).

use crate::buffer::ReadBuffer;
use crate::constants::{ccap_value, OracleType};
use crate::error::Result;
use crate::statement::ColumnInfo;

/// TTC field version that adds column annotations (23.1 ext 3).
const FIELD_VERSION_23_1_EXT_3: u8 = 20;

/// Parse describe info into column metadata.
///
/// Mirrors python-oracledb's `_process_describe_info` / `_process_metadata`.
pub(crate) fn parse_describe_info(
    buf: &mut ReadBuffer,
    ttc_field_version: u8,
) -> Result<Vec<ColumnInfo>> {
    buf.skip_ub4()?; // max row size
    let num_columns = buf.read_ub4()? as usize;
    if num_columns == 0 {
        return Ok(Vec::new());
    }
    buf.skip_ub1()?;

    // The count comes from the server: don't let it drive a huge allocation.
    let mut columns = Vec::with_capacity(num_columns.min(buf.remaining()));
    for _ in 0..num_columns {
        columns.push(parse_column(buf, ttc_field_version)?);
    }

    if buf.read_ub4()? > 0 {
        buf.skip_raw_bytes_chunked()?; // current date
    }
    buf.skip_ub4()?; // dcbflag
    buf.skip_ub4()?; // dcbmdbz
    buf.skip_ub4()?; // dcbmnpr
    buf.skip_ub4()?; // dcbmxpr
    if buf.read_ub4()? > 0 {
        buf.skip_raw_bytes_chunked()?; // dcbqcky
    }
    Ok(columns)
}

fn parse_column(buf: &mut ReadBuffer, ttc_field_version: u8) -> Result<ColumnInfo> {
    let ora_type_num = buf.read_u8()?;
    buf.skip_ub1()?; // flags
    let precision = buf.read_u8()?;
    let scale = buf.read_u8()?;
    let buffer_size = buf.read_ub4()?;
    buf.skip_ub4()?; // max number of array elements
    buf.skip_ub8()?; // cont flags
    buf.read_bytes_with_length_shared()?; // OID
    buf.skip_ub2()?; // version
    buf.skip_ub2()?; // charset id
    buf.read_u8()?; // charset form
    let max_size = buf.read_ub4()?;
    if ttc_field_version >= ccap_value::FIELD_VERSION_12_2 {
        buf.skip_ub4()?; // oaccolid
    }
    buf.read_u8()?; // nulls allowed
    buf.skip_ub1()?; // v7 length of name
    let name = buf.read_string_with_ub4_length()?.unwrap_or_default();
    let type_schema = buf.read_string_with_ub4_length()?;
    let type_name = buf.read_string_with_ub4_length()?;
    buf.skip_ub2()?; // column position
    buf.skip_ub4()?; // uds flags

    if ttc_field_version >= ccap_value::FIELD_VERSION_23_1 {
        buf.read_string_with_ub4_length()?; // domain schema
        buf.read_string_with_ub4_length()?; // domain name
    }

    if ttc_field_version >= FIELD_VERSION_23_1_EXT_3 {
        let num_annotations = buf.read_ub4()?;
        if num_annotations > 0 {
            buf.skip_ub1()?;
            let actual = buf.read_ub4()?;
            buf.skip_ub1()?;
            for _ in 0..actual {
                buf.read_string_with_ub4_length()?; // key
                buf.read_string_with_ub4_length()?; // value
                buf.skip_ub4()?; // flags
            }
            buf.skip_ub4()?; // flags
        }
    }

    if ttc_field_version >= ccap_value::FIELD_VERSION_23_4 {
        buf.skip_ub4()?; // vector dimensions
        buf.skip_ub1()?; // vector format
        buf.skip_ub1()?; // vector flags
    }

    let oracle_type = OracleType::try_from(ora_type_num).unwrap_or(OracleType::Varchar);
    let mut col = ColumnInfo::new(name, oracle_type);
    col.data_size = if max_size > 0 { max_size } else { buffer_size };
    col.precision = i16::from(precision);
    col.scale = i16::from(scale);
    col.type_schema = type_schema;
    col.type_name = type_name;
    Ok(col)
}
