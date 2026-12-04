# oracle-rs: refactor and security review findings

Branch: `dev_refactor`. Review date: 2026-12-04.

> **Status: work in progress. The tree does not compile yet.**
> The work stopped at the requested ~200k-token budget, partway through the refactor.
> Section 3 lists what is done, and section 4 lists what remains and how to finish it.
> Nothing has been committed.

## 1. How findings were verified

* The baseline was `cargo test`, with all unit tests passing. The integration suite was run against the
  project's own `tests/oracle/docker-compose.yml` (Oracle 23ai Free): **119/119 passed** on the
  unmodified code.
* The integration suite has no tests for error paths that are followed by further use of the connection,
  for long binds, or for large result sets. These were probed against the live database with a throwaway
  program, and the results are quoted below.
* The container `oracle-rs-test` is **still running**. Stop it with
  `docker compose -f tests/oracle/docker-compose.yml down`.

## 2. Findings

### 2.1 Critical / major bugs (confirmed against a live database)

| # | Finding | Evidence | Fix |
|---|---------|----------|-----|
| B1 | **Any SQL error kills the connection.** `send_marker` (`connection.rs` ~L5028) and `ConnectionInner::send_marker` (~L599) always write a 2-byte length plus 2 zero bytes. Protocol ≥ 315 (large SDU, which every 12c+ server uses) expects a 4-byte length. So the RESET marker announces a length of `len << 16`, and the server drops the session. | `SELECT * FROM no_such_table` returns `ConnectionClosedByServer`, and every later call returns `ConnectionClosed`. | Build every packet header through one helper that takes `large_sdu`. The OOB-check code already does this correctly. |
| B2 | **Query results are silently truncated to the prefetch size (100 rows).** `parse_query_response_with_columns` always returns `has_more_rows: false`, so neither `query()` nor the caller ever fetches the rest. | A 500-row `CONNECT BY` query returned `rows=100 more=false`. | Set `has_more_rows = error_code != 1403` (ORA-01403 marks the end of the fetch). `query()` should then call `fetch_more` until done. |
| B3 | **Responses larger than one TNS packet desync the connection.** Execute, fetch and PL/SQL paths call `receive()`, which reads exactly one packet. The rest of the response stays in the socket and is later parsed as the reply to the *next* request. | Three `VARCHAR2(4000)` columns × 100 rows gave `buffer underflow: need 4000 bytes but only 3691 available`. The next `SELECT 1 FROM DUAL` then returned **0 rows**. | Accumulate DATA packets and retry the (pure) parser while it reports underflow, or until the END_OF_RESPONSE or EOF data flag is seen. Parsers must also treat "ran out of bytes before the terminal ERROR/END_OF_RESPONSE message" as incomplete. `Capabilities::adjust_for_protocol` is never called, so END_OF_RESPONSE is never negotiated. |
| B4 | **Binding a string longer than 252 bytes hangs forever.** `write_bind_value` (`messages/execute.rs` ~L763, and the same for `Bytes`) writes `0xFE, ub4(len), data`. That is not the TTC long format, which is chunks of `ub4(len)+data` ending in `ub4(0)`, as `WriteBuffer::write_bytes_with_length` already does. | `SELECT LENGTH(:1) FROM DUAL` with a 1000-character bind never returned (10 s timeout). | Use `write_bytes_with_length`. |
| B5 | **Four divergent copies of the error-info parser.** These are `parse_error_info`, `parse_error_response`, `parse_error_info_with_rowcount` and `parse_error_message_info`. Only `_with_rowcount` skips the two fields that 21c+ servers add (`sql_type`, `server_checksum`). The others misread the error message on 21c/23ai. `parse_error_message_info` skips the ROWID as a fixed 10 bytes, but everywhere else (and in python-oracledb) it is UB-encoded. | Code review. | Use one `ErrorInfo` parser gated on `ttc_field_version`. |
| B6 | **LOB and BFILE errors are swallowed.** Every `parse_lob_*` uses `if let Ok((code, ..)) = self.parse_error_info(..)`. When the parse fails (see B5), the Oracle error is silently ignored and the operation "succeeds". | Code review. | Propagate the parse error. |
| B7 | `Config::connect_timeout` is never used. TCP connect and handshake can block forever. | Code review. | Wrap the connect and handshake in `tokio::time::timeout`. |
| B8 | `Connection::execute` (unlike `query`) does not call `handle_result`, so connection errors there do not mark the connection closed. `close_cursor` never closes the server-side cursor, which leaks cursors. | Code review. | |
| B9 | NUMBER columns are decoded into `Value::String` on the live path, but `row::RowDataDecoder` (exported, otherwise unused) decodes them to `Integer`/`Number`. As a result `row.get_i64()` returns `None` for every NUMBER column. | Integration tests compare numbers with `get_string(0) == Some("1")`. | Decode to `Value::Number`. The new `FromSql` impls convert it to integers, floats or `&str`. |

### 2.2 Security findings

| # | Severity | Finding | Status |
|---|----------|---------|--------|
| S1 | High | `Config` derives `Debug` with a plain `String` password, so `{:?}` of a config (e.g. in logs or panics) prints the DB password. `TlsConfig` does the same with `wallet_password`. | **Fixed**: new `Password` type (zeroized on drop, `Debug` prints `<redacted>`), used in both. Test added. |
| S2 | High | Secrets are not wiped. The password lives in `Config` for the connection's whole lifetime. `AuthMessage::clear_password` used `fill(0)`, which the compiler may optimise away. Derived secrets were never wiped: password hashes, decrypted server session key, client session key part, combo key (also copied into `Capabilities.combo_key` and never used again), `salt‖password` plaintext, and the speedy key. `encrypt_*` grew a `Vec` holding the plaintext, so reallocation left unwiped copies in freed memory. | **Done in `crypto.rs` and `messages/auth.rs`**: all of these are `Zeroizing` and buffers are pre-sized. `Config::take_password()` was added so the connection can drop the password after auth. **Still to do**: call it from `Connection`, and remove `Capabilities.combo_key`. |
| S3 | Medium | A malicious or MITM server can panic the client. `generate_12c_combo_key` slices `[..32]` and `generate_11g_combo_key` indexes up to `[39]` of the server-supplied session key. `generate_speedy_key` slices `[..80]`. In debug builds, `num_iters * 256 + num_requests` (`parse_io_vector`) and `-(value as i64)` (`read_oracle_int`) can overflow. | **Fixed** for crypto (bounds checks with errors, tests added) and `read_oracle_int`. **Open**: `parse_io_vector` overflow. |
| S4 | Medium | Unbounded allocation driven by the server. `receive()` allocates whatever length the 4-byte header claims (up to 4 GiB). Server-sent counts also feed `Vec::with_capacity` (`parse_return_parameters_internal`, `parse_describe_info`). | **Open**: cap the packet length (e.g. 4 MiB, twice Oracle's maximum SDU), reject `len < 8`, and clamp capacities to `buf.remaining()`. |
| S5 | Medium | SQL injection through `savepoint(name)` and `rollback_to_savepoint(name)` (`format!("SAVEPOINT {}", name)`). | **Open**: validate as a simple identifier (`Error::InvalidIdentifier` has been added for this). |
| S6 | Medium | TNS connect-descriptor injection. `host` and service name are spliced into `(DESCRIPTION=(ADDRESS=(HOST=…)…))` unescaped, so `"h)(HOST=evil"` adds clauses. | **Fixed**: `Config::validate()` rejects `( ) = \ " '` and control characters (test added). **Still to do**: call it in `connect_with_config`. |
| S7 | Low | Environment injection: `ORA_SDTZ` is spliced into `ALTER SESSION SET TIME_ZONE='…'`. | **Fixed**: validated as a time-zone name or offset; otherwise ignored with a warning. |
| S8 | Medium | TLS options that are silently not honoured. `ssl_server_dn_match` / `with_server_dn_match(Some(dn))` was never checked (a false sense of security). `danger_accept_invalid_certs()` was silently ignored. | **Fixed**: `build_client_config` now returns `FeatureNotSupported` for both, rather than pretending. |
| S9 | Low / informational | Phase-two auth accepts a missing `AUTH_SVR_RESPONSE`, so the server is never authenticated to the client. Over plain TCP a MITM can complete the handshake. | Not changed: strictness could break old servers and needs testing. Recommend making it an error, at least when TLS is off. |
| S10 | Low | The decrypted wallet private key is copied into a plain `Vec` for rustls. | Not changed; rustls owns it afterwards. |

### 2.3 Code-quality findings (refactor rationale)

* `connection.rs` is 5.4 k lines. `execute`, `query` and `execute_dml_sql` duplicate the statement-cache logic. The marker/reset protocol is implemented three times. "Send, receive, check MARKER, parse" is copy-pasted about 20 times.
* Dead or duplicate code: `transport::{Transport, TcpTransport}`, `messages::{describe::parse_describe_info, RedirectMessage, RefuseMessage}` (not used by the connection), `row::RowDataDecoder` and `row::parse_row_header`. There are also duplicate error variants (`Protocol`/`ProtocolError`, `ConnectionRedirect`/`ConnectionRedirected`) and the no-op `Config::with_drcp`.
* The public API exposes every protocol internal (`buffer`, `messages`, `packet`, `crypto`, `capabilities`, `constants`) and also re-exports the same items at the root.
* Each response was copied into a fresh `ReadBuffer` (`from_slice`), and every string and byte column was copied into a new `String`/`Vec`. The bit-vector path cloned the whole previous row for every row.

## 3. What has been changed so far (uncommitted)

| File | Change |
|------|--------|
| `Cargo.toml` | Added `zeroize = "1"`, the only new dependency. It was already in the lock file through rustls, so it adds no new crates. |
| `src/secret.rs` (new) | `Password`: zeroize on drop, redacted `Debug`, `From<String/&str>`. |
| `src/crypto.rs` | All secret outputs are `Zeroizing`; padding never reallocates; combo-key functions return `Result` with bounds checks; tests updated and new ones added. |
| `src/messages/auth.rs` | Password, combo key and all intermediates are zeroized; speedy-key slicing is safe; `ORA_SDTZ` is validated. |
| `src/config/` (split) | `mod.rs` (builder, `Password` field, `validate()`, `take_password()`) and `ezconnect.rs` (the `FromStr` parser). |
| `src/transport/tls.rs` | `wallet_password: Option<Password>`; unsupported options now return errors. |
| `src/buffer/read.rs` | Zero-copy `read_bytes_with_length_shared`, `read_raw_bytes_chunked_shared` and `read_str_with_length` (slices of the packet `Bytes`; only multi-chunk data is joined). Removed the per-call `Vec` allocations in `read_ub4`/`read_ub8`. Fixed the overflow in `read_oracle_int`. |
| `src/types/string.rs` (new) | `OracleString`: a UTF-8-validated, cheaply cloned view over `Bytes` that derefs to `str` and is created with no copy from the receive buffer. |
| `src/value/` (new) | `Value` with `String(OracleString)` and `Bytes(Bytes)`. `convert.rs` holds all `From` impls (moved out of `dbobject.rs` and `row.rs`), plus chrono. `from_sql.rs` holds the **`FromSql<'a>`** trait: `&'a str` and `&'a [u8]` borrow straight from the row and packet buffer, with no allocation; there are also integers (range-checked), floats, bool, chrono, `Option<T>`, and Oracle types. |
| `src/error.rs` | Added `TypeMismatch`, `ColumnNotFound`, `ColumnIndexOutOfRange` and `InvalidIdentifier`. |

## 4. Remaining work to finish the refactor

1. **`src/value/to_sql.rs`** (declared in `value/mod.rs` but not yet written). Add a `ToSql` trait returning `BindValue<'a>` (`Str(&'a str)`, `Bytes(&'a [u8])`, `Value(Cow<'a, Value>)`), with impls for `Value`, `&str`, `String`, `&[u8]`, integers, floats, bool, `Option<T>` and chrono. Change the public `query`/`execute` signature to `params: &[&(dyn ToSql + Sync)]` (the tokio-postgres style; `+ Sync` keeps the futures `Send`). Make `ExecuteMessage` hold borrowed `BindValue`s, so `&str` binds go straight into the write buffer. Fix B4 at the same time.
2. **`src/row.rs`**: drop the old `Value`/`RowDataDecoder`, keep `Row`, and add `Row::get<'a, T: FromSql<'a>>(&'a self, idx: impl RowIndex) -> Result<T>`, with `RowIndex` implemented for `usize` and `&str`. Column names should be `Arc<[String]>` shared by every row, instead of being cloned per row.
3. **Split `connection.rs`** into `connection/{mod,results,stream,transport,handshake,execute,fetch,lob,transaction,dbtype}.rs`. Move the pure response parsers into a crate-private `protocol/` module: `error_info.rs` (one parser, fixes B5/B6), `describe.rs`, `decode.rs` (column values built zero-copy from `ReadBuffer::new(packet.slice(8..))`), and `response.rs`. `transport.rs` should own a single `request(packet, parser)` helper covering the marker/reset handling, the large-SDU header (fixes B1), and multi-packet accumulation with parse-retry (fixes B3). Then apply B2, B7, B8 and S2–S6 there.
4. **Split the other long files**: `messages/execute.rs` (move bind encoding into `messages/execute/binds.rs`), `statement.rs` (`BindParam` and `ColumnInfo` into their own modules), and `types/oson.rs` (encoder and decoder).
5. **`lib.rs` facade**: make the protocol modules `pub(crate)`. Re-export a curated API (`Connection`, `Config`, `Password`, `Value`, `Row`, `FromSql`, `ToSql`, result types, `types::*`) plus a `prelude`. Move `tests/{packet,buffer,auth,capabilities,connection_handshake,statement}_tests.rs`, which exercise internals, into in-crate unit tests, and update `[[test]]` in `Cargo.toml`. Delete the dead code listed in 2.3.
6. Update the integration tests for the new API, and add regression tests for B1–B4: an error followed by reuse of the connection, a 1000-character bind, 500 rows, and rows larger than one packet.
7. Run `cargo test`, `cargo clippy --all-targets`, and `cargo test --test integration_tests -- --ignored --test-threads=1` against the container. The baseline is 119 passed.
