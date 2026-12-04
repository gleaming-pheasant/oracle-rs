//! Oracle database connections.
//!
//! [`Connection`] is the entry point: connect with [`Connection::connect`] or
//! [`Connection::connect_with_config`], then run statements.
//!
//! ```rust,no_run
//! use oracle_rs::Connection;
//!
//! # async fn example() -> oracle_rs::Result<()> {
//! let conn = Connection::connect("localhost:1521/FREEPDB1", "user", "password").await?;
//!
//! let result = conn
//!     .query("SELECT first_name FROM employees WHERE department_id = :1", &[&10])
//!     .await?;
//! for row in &result {
//!     let name: &str = row.get(0)?;
//!     println!("{name}");
//! }
//!
//! conn.commit().await?;
//! conn.close().await?;
//! # Ok(())
//! # }
//! ```
//!
//! The implementation is split by concern:
//!
//! * `transport` - packet framing, the BREAK/RESET exchange, multi-packet responses
//! * `handshake` - connect, protocol/data-type negotiation and authentication
//! * `execute` - queries, DML, PL/SQL, batches, fetching and cursors
//! * `lob` - LOB and BFILE operations
//! * `transaction` - commit, rollback, savepoints and ping

mod execute;
mod handshake;
mod lob;
mod results;
mod transaction;
mod transport;

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use tokio::net::TcpStream;
use tokio::sync::{Mutex, MutexGuard};

use crate::buffer::WriteBuffer;
use crate::config::Config;
use crate::constants::{FunctionCode, MessageType};
use crate::error::{Error, Result};
use crate::transport::{connect_tls, TlsConfig};

pub use results::{ConnectionState, PlsqlResult, QueryOptions, QueryResult, ServerInfo};
use transport::{OracleStream, Transport};

/// Bind parameters: a slice of references to anything implementing
/// [`ToSql`](crate::ToSql), e.g. `&[&1, &"text", &Some(2.5)]`.
pub type Params<'a> = &'a [&'a (dyn crate::ToSql + Sync)];

/// Source of connection ids
static CONNECTION_ID_COUNTER: AtomicU32 = AtomicU32::new(1);

/// A connection to an Oracle database.
///
/// Requests on one connection are serialized; use a pool to run statements
/// concurrently.
pub struct Connection {
    inner: Mutex<Transport>,
    config: Config,
    closed: AtomicBool,
    id: u32,
}

impl std::fmt::Debug for Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connection")
            .field("id", &self.id)
            .field("config", &self.config)
            .field("closed", &self.is_closed())
            .finish_non_exhaustive()
    }
}

impl Connection {
    /// Connect using an EZConnect string (`host[:port]/service`).
    ///
    /// # Errors
    ///
    /// Returns an error if the connect string is invalid, the server cannot be
    /// reached within the connect timeout, or authentication fails.
    pub async fn connect(connect_string: &str, username: &str, password: &str) -> Result<Self> {
        let mut config: Config = connect_string.parse()?;
        config.username = username.to_string();
        config.set_password(password);
        Self::connect_with_config(config).await
    }

    /// Connect using a [`Config`].
    ///
    /// The whole connect sequence (TCP, TLS, negotiation and authentication) is
    /// bounded by [`Config::connect_timeout`].
    ///
    /// ```rust,no_run
    /// use oracle_rs::{Config, Connection};
    ///
    /// # async fn example() -> oracle_rs::Result<()> {
    /// let config = Config::new("localhost", 1521, "FREEPDB1", "user", "password")
    ///     .with_statement_cache_size(50);
    /// let conn = Connection::connect_with_config(config).await?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns an error if the configuration is invalid, the server cannot be
    /// reached within the connect timeout, or authentication fails.
    pub async fn connect_with_config(mut config: Config) -> Result<Self> {
        config.validate()?;
        let timeout = config.connect_timeout;
        let connect = async {
            let tcp = TcpStream::connect(config.socket_addr()).await?;
            tcp.set_nodelay(true)?;
            let stream = if config.is_tls_enabled() {
                let tls_config = config.tls_config.clone().unwrap_or_else(TlsConfig::new);
                OracleStream::Tls(Box::new(connect_tls(tcp, &config.host, &tls_config).await?))
            } else {
                OracleStream::Plain(tcp)
            };
            let mut transport = Transport::new(stream, config.stmtcachesize);
            handshake::perform(&mut transport, &config).await?;
            Ok::<_, Error>(transport)
        };
        let transport = if timeout.is_zero() {
            connect.await?
        } else {
            tokio::time::timeout(timeout, connect)
                .await
                .map_err(|_| Error::ConnectionTimeout(timeout))??
        };

        // The password is no longer needed: drop (and zeroize) it.
        drop(config.take_password());

        Ok(Connection {
            inner: Mutex::new(transport),
            config,
            closed: AtomicBool::new(false),
            id: CONNECTION_ID_COUNTER.fetch_add(1, Ordering::Relaxed),
        })
    }

    /// The connection id (unique within this process)
    #[must_use]
    pub fn id(&self) -> u32 {
        self.id
    }

    /// The configuration used to connect (without the password)
    #[must_use]
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Whether the connection has been closed or found broken
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }

    /// Mark the connection as closed; further operations fail fast.
    pub fn mark_closed(&self) {
        self.closed.store(true, Ordering::Relaxed);
    }

    /// Information about the server
    pub async fn server_info(&self) -> ServerInfo {
        self.inner.lock().await.server_info.clone()
    }

    /// Current protocol state
    pub async fn state(&self) -> ConnectionState {
        self.inner.lock().await.state
    }

    /// Discard all cached statements.
    pub async fn clear_statement_cache(&self) {
        if let Some(cache) = self.inner.lock().await.statement_cache.as_mut() {
            cache.clear();
        }
    }

    /// Close the connection, logging off first if possible.
    ///
    /// # Errors
    ///
    /// Never fails at present; the `Result` is kept for future use.
    pub async fn close(&self) -> Result<()> {
        if self.closed.swap(true, Ordering::Relaxed) {
            return Ok(());
        }
        let mut inner = self.inner.lock().await;
        if inner.state == ConnectionState::Ready {
            // Best effort: the server closes the session either way.
            let _ = simple_function(&mut inner, FunctionCode::Logoff).await;
        }
        inner.state = ConnectionState::Closed;
        inner.stream = None;
        Ok(())
    }

    /// Lock the transport for a call, failing fast if the connection is unusable.
    async fn lock_ready(&self) -> Result<MutexGuard<'_, Transport>> {
        if self.is_closed() {
            return Err(Error::ConnectionClosed);
        }
        let inner = self.inner.lock().await;
        match inner.state {
            ConnectionState::Ready => Ok(inner),
            ConnectionState::Closed => {
                self.mark_closed();
                Err(Error::ConnectionClosed)
            }
            _ => Err(Error::ConnectionNotReady),
        }
    }

    /// Record a broken connection.
    fn track<T>(&self, result: Result<T>) -> Result<T> {
        if let Err(e) = &result {
            if e.is_connection_error() {
                self.mark_closed();
            }
        }
        result
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Relaxed);
    }
}

/// Call a function that has no arguments (commit, rollback, ping, logoff).
async fn simple_function(inner: &mut Transport, function: FunctionCode) -> Result<()> {
    let build = |t: &Transport, seq: u8| {
        let mut buf = WriteBuffer::new();
        buf.write_bytes(&[0; crate::constants::PACKET_HEADER_SIZE])?; // rewritten when sent
        buf.write_u16_be(0)?; // data flags
        buf.write_u8(MessageType::Function as u8)?;
        buf.write_u8(function as u8)?;
        buf.write_u8(seq)?;
        if t.ttc_field_version() >= crate::constants::ccap_value::FIELD_VERSION_23_1_EXT_1 {
            buf.write_ub8(0)?; // token number
        }
        Ok(buf.freeze())
    };
    let result = inner.call(build, crate::protocol::response::parse_status).await;
    if function == FunctionCode::Logoff {
        // The server may close the socket instead of answering.
        return Ok(());
    }
    result
}

/// Reject savepoint names that are not plain Oracle identifiers.
///
/// Savepoint names cannot be bound, so they are interpolated into SQL; this
/// check prevents SQL injection through them.
fn validate_identifier(name: &str) -> Result<()> {
    let mut chars = name.chars();
    let valid = name.len() <= 128
        && chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '$' | '#'));
    if valid {
        Ok(())
    } else {
        Err(Error::InvalidIdentifier(name.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers() {
        assert!(validate_identifier("SP1").is_ok());
        assert!(validate_identifier("my_save$point#2").is_ok());
        assert!(validate_identifier("").is_err());
        assert!(validate_identifier("1abc").is_err());
        assert!(validate_identifier("x; DROP TABLE t").is_err());
        assert!(validate_identifier("a\"b").is_err());
    }
}
