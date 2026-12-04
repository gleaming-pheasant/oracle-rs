//! Transaction control and liveness checks.

use crate::constants::FunctionCode;
use crate::error::Result;

use super::{simple_function, validate_identifier, Connection};

impl Connection {
    /// Commit the current transaction.
    ///
    /// # Errors
    ///
    /// Returns the Oracle error if the commit fails, or an error if the
    /// connection is unusable.
    pub async fn commit(&self) -> Result<()> {
        self.function(FunctionCode::Commit).await
    }

    /// Roll back the current transaction.
    ///
    /// # Errors
    ///
    /// Returns the Oracle error if the rollback fails, or an error if the
    /// connection is unusable.
    pub async fn rollback(&self) -> Result<()> {
        self.function(FunctionCode::Rollback).await
    }

    /// Check that the connection is alive with a round trip to the server.
    ///
    /// # Errors
    ///
    /// Returns an error if the server does not answer.
    pub async fn ping(&self) -> Result<()> {
        self.function(FunctionCode::Ping).await
    }

    /// Create a savepoint.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidIdentifier`](crate::Error::InvalidIdentifier)
    /// unless `name` is a simple identifier (letters, digits, `_`, `$`, `#`,
    /// starting with a letter), or the Oracle error.
    pub async fn savepoint(&self, name: &str) -> Result<()> {
        validate_identifier(name)?;
        self.execute(&format!("SAVEPOINT {name}"), &[]).await.map(drop)
    }

    /// Roll back to a savepoint.
    ///
    /// # Errors
    ///
    /// As for [`savepoint`](Self::savepoint).
    pub async fn rollback_to_savepoint(&self, name: &str) -> Result<()> {
        validate_identifier(name)?;
        self.execute(&format!("ROLLBACK TO SAVEPOINT {name}"), &[]).await.map(drop)
    }

    async fn function(&self, function: FunctionCode) -> Result<()> {
        let mut inner = self.lock_ready().await?;
        let result = simple_function(&mut inner, function).await;
        self.track(result)
    }
}
