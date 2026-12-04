//! Statement execution: queries, DML, PL/SQL, batches, fetching and cursors.

use std::borrow::Cow;

use crate::batch::{BatchBinds, BatchResult};
use crate::constants::{BindDirection, FetchOrientation, OracleType};
use crate::cursor::{ScrollResult, ScrollableCursor};
use crate::error::{Error, Result};
use crate::implicit::ImplicitResult;
use crate::messages::{BindMetadata, ExecuteMessage, ExecuteOptions, FetchMessage};
use crate::protocol::response::{parse_dml, parse_plsql, parse_query, DmlResponse, QueryResponse};
use crate::row::Row;
use crate::statement::{BindParam, ColumnInfo, Statement, StatementType};
use crate::types::RefCursor;
use crate::value::{BindValue, ToSql, Value};

use super::transport::Transport;
use super::{Connection, Params, PlsqlResult, QueryResult};

/// Rows requested per round trip
const ARRAY_SIZE: u32 = 100;

impl Connection {
    /// Run a query and return all of its rows.
    ///
    /// ```rust,no_run
    /// # async fn example(conn: oracle_rs::Connection) -> oracle_rs::Result<()> {
    /// let result = conn
    ///     .query("SELECT id, name FROM users WHERE dept = :1", &[&"SALES"])
    ///     .await?;
    /// for row in &result {
    ///     let id: i64 = row.get(0)?;
    ///     let name: &str = row.get("NAME")?;
    ///     println!("{id} {name}");
    /// }
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns the Oracle error if the statement fails, or an error if the
    /// connection is unusable.
    pub async fn query(&self, sql: &str, params: Params<'_>) -> Result<QueryResult> {
        let binds = to_binds(params);
        let mut inner = self.lock_ready().await?;
        let result = run_cached(&mut inner, sql, &binds, Kind::Query).await;
        self.track(result)
    }

    /// Execute any statement. Queries return their rows; other statements
    /// return the number of rows affected in [`QueryResult::rows_affected`].
    ///
    /// # Errors
    ///
    /// Returns the Oracle error if the statement fails, or an error if the
    /// connection is unusable.
    pub async fn execute(&self, sql: &str, params: Params<'_>) -> Result<QueryResult> {
        let binds = to_binds(params);
        let mut inner = self.lock_ready().await?;
        let result = run_cached(&mut inner, sql, &binds, Kind::Auto).await;
        self.track(result)
    }

    /// Execute a DML statement and return the number of rows affected.
    ///
    /// # Errors
    ///
    /// Returns the Oracle error if the statement fails, or an error if the
    /// connection is unusable.
    pub async fn execute_dml_sql(&self, sql: &str, params: Params<'_>) -> Result<u64> {
        let binds = to_binds(params);
        let mut inner = self.lock_ready().await?;
        let result = run_cached(&mut inner, sql, &binds, Kind::Dml).await;
        self.track(result).map(|r| r.rows_affected)
    }

    /// Execute a PL/SQL block with IN, OUT and IN OUT parameters.
    ///
    /// ```rust,no_run
    /// use oracle_rs::{BindParam, OracleType, Value};
    /// # async fn example(conn: oracle_rs::Connection) -> oracle_rs::Result<()> {
    /// let result = conn
    ///     .execute_plsql(
    ///         "BEGIN :2 := UPPER(:1); END;",
    ///         &[
    ///             BindParam::input(Value::from("hello")),
    ///             BindParam::output(OracleType::Varchar, 100),
    ///         ],
    ///     )
    ///     .await?;
    /// assert_eq!(result.get_string(0), Some("HELLO"));
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns the Oracle error if the block fails, or an error if the
    /// connection is unusable.
    pub async fn execute_plsql(&self, sql: &str, params: &[BindParam]) -> Result<PlsqlResult> {
        let statement = Statement::new(sql);
        // OUT parameters still need a (placeholder) value in the request.
        let values: Vec<Value> = params
            .iter()
            .map(|p| {
                if p.direction == BindDirection::Output {
                    p.placeholder_value()
                } else {
                    p.value.clone().unwrap_or(Value::Null)
                }
            })
            .collect();
        let metadata = params
            .iter()
            .zip(&values)
            .map(|(p, v)| BindMetadata {
                oracle_type: p.oracle_type,
                buffer_size: if p.buffer_size > 0 {
                    p.buffer_size
                } else {
                    default_buffer_size(v)
                },
            })
            .collect();
        let binds = values.iter().map(|v| BindValue::Value(Cow::Borrowed(v))).collect();

        let mut inner = self.lock_ready().await?;
        let result = inner
            .call(
                |t, seq| {
                    let mut msg = ExecuteMessage::new(&statement, ExecuteOptions::for_plsql());
                    msg.set_bind_values(binds);
                    msg.set_bind_metadata(metadata);
                    msg.set_sequence_number(seq);
                    msg.build_request_with_sdu(&t.capabilities, t.large_sdu)
                },
                |payload, ttc| parse_plsql(payload, ttc, params),
            )
            .await
            .map(|r| PlsqlResult {
                out_values: r.out_values,
                rows_affected: r.row_count,
                cursor_id: r.cursor_id,
                implicit_results: r.implicit_results,
            });
        self.track(result)
    }

    /// Execute a DML statement once per row of bind values (array DML).
    ///
    /// # Errors
    ///
    /// Returns an error if the batch is invalid, the statement fails, or the
    /// connection is unusable.
    pub async fn execute_batch(&self, batch: &BatchBinds) -> Result<BatchResult> {
        batch.validate()?;
        if batch.rows.is_empty() {
            return Ok(BatchResult::new());
        }
        let mut options = ExecuteOptions::for_dml(batch.options.auto_commit);
        options.num_execs = u32::try_from(batch.rows.len())
            .map_err(|_| Error::Protocol("batch has too many rows".into()))?;
        options.batch_errors = batch.options.batch_errors;
        options.dml_row_counts = batch.options.array_dml_row_counts;
        let rows: Vec<Vec<BindValue<'_>>> = batch
            .rows
            .iter()
            .map(|row| row.iter().map(ToSql::to_sql).collect())
            .collect();
        let want_counts = batch.options.array_dml_row_counts;

        let mut inner = self.lock_ready().await?;
        let result = inner
            .call(
                |t, seq| {
                    let mut msg = ExecuteMessage::new(&batch.statement, options);
                    msg.set_batch_bind_values(rows);
                    msg.set_sequence_number(seq);
                    msg.build_request_with_sdu(&t.capabilities, t.large_sdu)
                },
                |payload, ttc| parse_dml(payload, ttc, want_counts),
            )
            .await;
        if let Ok(r) = &result {
            // Batch statements are not cached: close the cursor.
            inner.close_cursor_later(r.cursor_id);
        }
        let result = result.map(|r| {
            let mut out = BatchResult::new();
            out.total_rows_affected = r.rows_affected;
            out.success_count = batch.rows.len();
            out.row_counts = r.row_counts;
            out
        });
        self.track(result)
    }

    /// Fetch the next `fetch_size` rows of an open cursor.
    ///
    /// [`query`](Self::query) already returns every row; this is for cursors
    /// that are read incrementally.
    ///
    /// # Errors
    ///
    /// Returns the Oracle error if the fetch fails, or an error if the
    /// connection is unusable.
    pub async fn fetch_more(
        &self,
        cursor_id: u16,
        columns: &[ColumnInfo],
        fetch_size: u32,
    ) -> Result<QueryResult> {
        let mut inner = self.lock_ready().await?;
        let result = fetch(&mut inner, cursor_id, columns, fetch_size, None)
            .await
            .map(|r| into_query_result(r, columns));
        self.track(result)
    }

    /// Fetch all rows of a REF CURSOR returned by PL/SQL, then close it.
    ///
    /// # Errors
    ///
    /// Returns an error if the cursor is not open, the fetch fails, or the
    /// connection is unusable.
    pub async fn fetch_cursor(&self, cursor: &RefCursor) -> Result<QueryResult> {
        self.fetch_cursor_with_size(cursor, ARRAY_SIZE).await
    }

    /// Like [`fetch_cursor`](Self::fetch_cursor), fetching `fetch_size` rows
    /// per round trip.
    ///
    /// # Errors
    ///
    /// Returns an error if the cursor is not open, the fetch fails, or the
    /// connection is unusable.
    pub async fn fetch_cursor_with_size(&self, cursor: &RefCursor, fetch_size: u32) -> Result<QueryResult> {
        if cursor.cursor_id() == 0 {
            return Err(Error::InvalidCursor("cursor id is 0 (not initialized)".to_string()));
        }
        let fetch_size = fetch_size.max(1);
        let mut stmt = Statement::new("");
        stmt.set_cursor_id(cursor.cursor_id());
        stmt.set_columns(cursor.columns().to_vec());
        stmt.set_executed(true);
        stmt.set_statement_type(StatementType::Query);

        let mut inner = self.lock_ready().await?;
        let result = async {
            let first = inner
                .call(
                    |t, seq| {
                        let mut msg = ExecuteMessage::new(&stmt, ExecuteOptions::for_ref_cursor(fetch_size));
                        msg.set_sequence_number(seq);
                        msg.build_request_with_sdu(&t.capabilities, t.large_sdu)
                    },
                    |payload, ttc| parse_query(payload, ttc, cursor.columns(), None),
                )
                .await?;
            let response = fetch_remaining(&mut inner, cursor.cursor_id(), first, fetch_size).await?;
            inner.close_cursor_later(cursor.cursor_id());
            Ok(into_query_result(response, cursor.columns()))
        }
        .await;
        self.track(result)
    }

    /// Fetch all rows of an implicit result set (`DBMS_SQL.RETURN_RESULT`).
    ///
    /// # Errors
    ///
    /// See [`fetch_cursor`](Self::fetch_cursor).
    pub async fn fetch_implicit_result(&self, result: &ImplicitResult) -> Result<QueryResult> {
        self.fetch_implicit_result_with_size(result, ARRAY_SIZE).await
    }

    /// Like [`fetch_implicit_result`](Self::fetch_implicit_result), fetching
    /// `fetch_size` rows per round trip.
    ///
    /// # Errors
    ///
    /// See [`fetch_cursor`](Self::fetch_cursor).
    pub async fn fetch_implicit_result_with_size(
        &self,
        result: &ImplicitResult,
        fetch_size: u32,
    ) -> Result<QueryResult> {
        let cursor = RefCursor::new(result.cursor_id, result.columns.clone());
        self.fetch_cursor_with_size(&cursor, fetch_size).await
    }

    /// Open a scrollable cursor for `sql`.
    ///
    /// # Errors
    ///
    /// Returns the Oracle error if the statement fails, or an error if the
    /// connection is unusable.
    pub async fn open_scrollable_cursor(&self, sql: &str) -> Result<ScrollableCursor> {
        let statement = Statement::new(sql);
        let mut options = ExecuteOptions::for_query(1);
        options.scrollable = true;

        let mut inner = self.lock_ready().await?;
        let result = inner
            .call(
                |t, seq| {
                    let mut msg = ExecuteMessage::new(&statement, options);
                    msg.set_sequence_number(seq);
                    msg.build_request_with_sdu(&t.capabilities, t.large_sdu)
                },
                |payload, ttc| parse_query(payload, ttc, &[], None),
            )
            .await
            .map(|r| ScrollableCursor::new(r.cursor_id, r.columns));
        self.track(result)
    }

    /// Move a scrollable cursor and fetch the row at the new position.
    ///
    /// # Errors
    ///
    /// Returns [`Error::CursorClosed`] if the cursor was closed, the Oracle
    /// error if the fetch fails, or an error if the connection is unusable.
    pub async fn scroll(
        &self,
        cursor: &mut ScrollableCursor,
        orientation: FetchOrientation,
        offset: i64,
    ) -> Result<ScrollResult> {
        if !cursor.is_open() {
            return Err(Error::CursorClosed);
        }
        let mut stmt = Statement::new("");
        stmt.set_cursor_id(cursor.cursor_id);
        stmt.set_columns(cursor.columns.clone());
        stmt.set_executed(true);
        stmt.set_statement_type(StatementType::Query);

        let target = match orientation {
            FetchOrientation::First => 1,
            FetchOrientation::Last => 0, // the server works it out
            FetchOrientation::Absolute => offset,
            FetchOrientation::Relative => cursor.position.saturating_add(offset),
            FetchOrientation::Next => cursor.position.saturating_add(1),
            FetchOrientation::Prior => cursor.position.saturating_sub(1),
            FetchOrientation::Current => cursor.position,
        };
        let mut options = ExecuteOptions::for_query(1);
        options.scrollable = true;
        options.scroll_operation = true;
        options.fetch_orientation = orientation as u32;
        options.fetch_pos = u32::try_from(target.max(0)).unwrap_or(u32::MAX);

        let mut inner = self.lock_ready().await?;
        let response = inner
            .call(
                |t, seq| {
                    let mut msg = ExecuteMessage::new(&stmt, options);
                    msg.set_sequence_number(seq);
                    msg.build_request_with_sdu(&t.capabilities, t.large_sdu)
                },
                |payload, ttc| parse_query(payload, ttc, &cursor.columns, None),
            )
            .await;
        drop(inner);
        let response = self.track(response)?;

        // For scrollable cursors the row count is the position of the row.
        let new_position = if response.rows.is_empty() {
            match orientation {
                FetchOrientation::First => 0,
                FetchOrientation::Last => {
                    i64::try_from(cursor.row_count.unwrap_or(0)).unwrap_or(i64::MAX).saturating_add(1)
                }
                _ => target,
            }
        } else {
            i64::try_from(response.row_count).unwrap_or(i64::MAX)
        };
        cursor.update_position(new_position);

        let mut result = ScrollResult::new(response.rows, new_position);
        result.at_end = !response.more_rows;
        result.at_beginning = new_position <= 1;
        Ok(result)
    }

    /// Close a scrollable cursor, releasing it on the server.
    ///
    /// # Errors
    ///
    /// Never fails at present; the server cursor is closed with the next call.
    pub async fn close_cursor(&self, cursor: &mut ScrollableCursor) -> Result<()> {
        if cursor.is_open() {
            cursor.mark_closed();
            self.inner.lock().await.close_cursor_later(cursor.cursor_id);
        }
        Ok(())
    }

    /// Look up a user-defined type (`SCHEMA.NAME`, or `NAME` in the
    /// connected user's schema).
    ///
    /// # Errors
    ///
    /// Returns ORA-04043 if the type does not exist, or the error from the
    /// dictionary queries.
    pub async fn get_type(&self, type_name: &str) -> Result<crate::dbobject::DbObjectType> {
        use crate::dbobject::{CollectionType, DbObjectType};

        let (schema, name) = parse_type_name(type_name, &self.config.username);
        let not_found = |what: &str| Error::OracleError {
            code: 4043,
            message: format!("{what} {schema}.{name} not found"),
        };

        let info = self
            .query(
                "SELECT typecode, type_oid FROM all_types WHERE owner = :1 AND type_name = :2",
                &[&schema, &name],
            )
            .await?;
        let row = info.first().ok_or_else(|| not_found("type"))?;
        let typecode: Option<&str> = row.get(0)?;
        let type_oid: Option<Vec<u8>> = row.get(1)?;

        if typecode != Some("COLLECTION") {
            let mut obj_type = DbObjectType::new(schema.clone(), name.clone());
            obj_type.oid = type_oid;
            return Ok(obj_type);
        }

        let coll = self
            .query(
                "SELECT coll_type, elem_type_name FROM all_coll_types WHERE owner = :1 AND type_name = :2",
                &[&schema, &name],
            )
            .await?;
        let row = coll.first().ok_or_else(|| not_found("collection type"))?;
        let coll_type: Option<&str> = row.get(0)?;
        let elem_type: Option<&str> = row.get(1)?;
        let collection_type = match coll_type {
            Some("TABLE") => CollectionType::NestedTable,
            _ => CollectionType::Varray,
        };
        let element_type = oracle_type_from_name(elem_type.unwrap_or("VARCHAR2"));
        let mut obj_type = DbObjectType::collection(schema.clone(), name.clone(), collection_type, element_type);
        obj_type.oid = type_oid;
        Ok(obj_type)
    }
}

/// Convert caller parameters to bind values (borrowing where possible).
fn to_binds<'a>(params: Params<'a>) -> Vec<BindValue<'a>> {
    params.iter().map(|p| p.to_sql()).collect()
}

/// Buffer size for an IN bind without an explicit size.
fn default_buffer_size(value: &Value) -> u32 {
    let len = |n: usize| u32::try_from(n.max(1)).unwrap_or(u32::MAX);
    match value {
        Value::String(s) => len(s.len()),
        Value::Bytes(b) => len(b.len()),
        Value::Integer(_) | Value::Number(_) => 22,
        Value::Float(_) => 8,
        Value::Boolean(_) => 1,
        Value::Timestamp(_) => 13,
        Value::Date(_) => 7,
        Value::RowId(_) => 18,
        _ => 100,
    }
}

/// How to run a statement
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Query,
    Dml,
    /// Decide from the statement type
    Auto,
}

/// Execute `sql` using (and maintaining) the statement cache.
async fn run_cached(
    inner: &mut Transport,
    sql: &str,
    binds: &[BindValue<'_>],
    kind: Kind,
) -> Result<QueryResult> {
    let cached = inner.statement_cache.as_mut().and_then(|c| c.get(sql));
    let from_cache = cached.is_some();
    let statement = cached.unwrap_or_else(|| Statement::new(sql));
    let is_query = match kind {
        Kind::Query => true,
        Kind::Dml => false,
        Kind::Auto => statement.statement_type() == StatementType::Query,
    };

    let result = if is_query {
        run_query(inner, &statement, binds).await
    } else {
        run_dml(inner, &statement, binds).await.map(|r| QueryResult {
            rows_affected: r.rows_affected,
            cursor_id: r.cursor_id,
            ..QueryResult::default()
        })
    };

    match &result {
        Ok(r) if r.cursor_id != 0 => {
            let mut keep = statement;
            if keep.cursor_id() != 0 && keep.cursor_id() != r.cursor_id {
                inner.close_cursor_later(keep.cursor_id());
            }
            keep.set_cursor_id(r.cursor_id);
            keep.set_executed(true);
            if is_query && !r.columns.is_empty() {
                keep.set_columns(r.columns.clone());
            }
            let cacheable = !keep.is_ddl();
            match inner.statement_cache.as_mut() {
                Some(cache) if cacheable => {
                    if let Some(old) = cache.put(sql.to_string(), keep) {
                        inner.close_cursor_later(old);
                    }
                }
                _ => inner.close_cursor_later(r.cursor_id),
            }
        }
        Ok(_) => {
            if let Some(cache) = inner.statement_cache.as_mut() {
                cache.return_statement(sql);
            }
        }
        Err(_) if from_cache => {
            // The cursor's state is unknown after a failure: discard it.
            if let Some(id) = inner.statement_cache.as_mut().and_then(|c| c.remove(sql)) {
                inner.close_cursor_later(id);
            }
        }
        Err(_) => {}
    }
    result
}

/// Execute a query and fetch all of its rows.
async fn run_query(inner: &mut Transport, statement: &Statement, binds: &[BindValue<'_>]) -> Result<QueryResult> {
    let known_columns = statement.columns().to_vec();
    let mut response = inner
        .call(
            |t, seq| {
                let mut msg = ExecuteMessage::new(statement, ExecuteOptions::for_query(ARRAY_SIZE));
                if !binds.is_empty() {
                    msg.set_bind_values(binds.to_vec());
                }
                msg.set_sequence_number(seq);
                msg.build_request_with_sdu(&t.capabilities, t.large_sdu)
            },
            |payload, ttc| parse_query(payload, ttc, &known_columns, None),
        )
        .await?;
    if response.columns.is_empty() {
        response.columns = known_columns;
    }

    // LOB columns must be re-defined so their data is returned inline.
    if response.columns.iter().any(ColumnInfo::is_lob) && !statement.requires_define() {
        let mut define = statement.clone();
        define.set_columns(response.columns.clone());
        define.set_cursor_id(response.cursor_id);
        define.set_requires_define(true);
        define.set_no_prefetch(true);
        define.set_executed(true);
        let columns = response.columns.clone();
        let cursor_id = response.cursor_id;
        response = inner
            .call(
                |t, seq| {
                    let mut msg = ExecuteMessage::new(&define, ExecuteOptions::for_query(ARRAY_SIZE));
                    msg.set_sequence_number(seq);
                    msg.build_request_with_sdu(&t.capabilities, t.large_sdu)
                },
                |payload, ttc| parse_query(payload, ttc, &columns, None),
            )
            .await?;
        response.columns = columns;
        if response.cursor_id == 0 {
            response.cursor_id = cursor_id;
        }
    }

    let cursor_id = response.cursor_id;
    let response = fetch_remaining(inner, cursor_id, response, ARRAY_SIZE).await?;
    let columns = response.columns.clone();
    Ok(into_query_result(response, &columns))
}

/// Keep fetching until the server reports the end of the result set.
async fn fetch_remaining(
    inner: &mut Transport,
    cursor_id: u16,
    mut response: QueryResponse,
    fetch_size: u32,
) -> Result<QueryResponse> {
    if response.columns.is_empty() {
        return Ok(response);
    }
    while response.more_rows && cursor_id != 0 {
        let next = fetch(inner, cursor_id, &response.columns, fetch_size, response.rows.last()).await?;
        // A fetch that returns nothing and claims more rows would loop forever.
        let progressed = !next.rows.is_empty();
        response.rows.extend(next.rows);
        response.row_count = next.row_count;
        response.more_rows = next.more_rows && progressed;
    }
    Ok(response)
}

/// One FETCH round trip.
async fn fetch(
    inner: &mut Transport,
    cursor_id: u16,
    columns: &[ColumnInfo],
    fetch_size: u32,
    previous: Option<&Row>,
) -> Result<QueryResponse> {
    let mut response = inner
        .call(
            |t, seq| FetchMessage::new(cursor_id, fetch_size).build_request_with(seq, t.ttc_field_version()),
            |payload, ttc| parse_query(payload, ttc, columns, previous),
        )
        .await?;
    if response.columns.is_empty() {
        response.columns = columns.to_vec();
    }
    if response.cursor_id == 0 {
        response.cursor_id = cursor_id;
    }
    Ok(response)
}

/// Execute a non-query statement.
async fn run_dml(inner: &mut Transport, statement: &Statement, binds: &[BindValue<'_>]) -> Result<DmlResponse> {
    inner
        .call(
            |t, seq| {
                let mut msg = ExecuteMessage::new(statement, ExecuteOptions::for_dml(false));
                if !binds.is_empty() {
                    msg.set_bind_values(binds.to_vec());
                }
                msg.set_sequence_number(seq);
                msg.build_request_with_sdu(&t.capabilities, t.large_sdu)
            },
            |payload, ttc| parse_dml(payload, ttc, false),
        )
        .await
}

fn into_query_result(response: QueryResponse, columns: &[ColumnInfo]) -> QueryResult {
    QueryResult {
        columns: if response.columns.is_empty() {
            columns.to_vec()
        } else {
            response.columns
        },
        rows: response.rows,
        rows_affected: response.row_count,
        has_more_rows: response.more_rows,
        cursor_id: response.cursor_id,
    }
}

/// Split `SCHEMA.NAME` (or `NAME`) into upper-cased parts.
fn parse_type_name(type_name: &str, default_schema: &str) -> (String, String) {
    match type_name.split_once('.') {
        Some((schema, name)) => (schema.to_uppercase(), name.to_uppercase()),
        None => (default_schema.to_uppercase(), type_name.to_uppercase()),
    }
}

/// Oracle type for a collection element type name from the data dictionary.
fn oracle_type_from_name(type_name: &str) -> OracleType {
    match type_name.to_uppercase().as_str() {
        "NUMBER" | "INTEGER" | "INT" | "SMALLINT" => OracleType::Number,
        "FLOAT" | "REAL" | "DOUBLE PRECISION" | "BINARY_DOUBLE" => OracleType::BinaryDouble,
        "BINARY_FLOAT" => OracleType::BinaryFloat,
        "CHAR" | "NCHAR" => OracleType::Char,
        "DATE" => OracleType::Date,
        "TIMESTAMP" => OracleType::Timestamp,
        "TIMESTAMP WITH TIME ZONE" => OracleType::TimestampTz,
        "TIMESTAMP WITH LOCAL TIME ZONE" => OracleType::TimestampLtz,
        "RAW" => OracleType::Raw,
        "BLOB" => OracleType::Blob,
        "CLOB" | "NCLOB" => OracleType::Clob,
        "BOOLEAN" | "PL/SQL BOOLEAN" => OracleType::Boolean,
        "ROWID" | "UROWID" => OracleType::Rowid,
        _ => OracleType::Varchar, // VARCHAR2, XMLTYPE and anything unknown
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn type_names() {
        assert_eq!(parse_type_name("t", "scott"), ("SCOTT".into(), "T".into()));
        assert_eq!(parse_type_name("hr.t", "scott"), ("HR".into(), "T".into()));
        assert_eq!(oracle_type_from_name("number"), OracleType::Number);
    }
}
