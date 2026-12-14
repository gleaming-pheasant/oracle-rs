//! Statement caching for improved performance
//!
//! This module provides client-side statement caching to avoid repeated
//! parsing of SQL statements on the Oracle server. When a statement is
//! executed, its cursor ID and metadata are cached. Subsequent executions
//! of the same SQL text can reuse the cached cursor, skipping the parse phase.
//!
//! # Server-side cursor cleanup
//!
//! Following python-oracledb, cursors that the client no longer needs (evicted
//! from the cache, closed after an error, or replaced by a newer cursor for the
//! same SQL) are queued here. The connection drains the queue with
//! [`StatementCache::take_cursors_to_close`] and sends the ids to the server as
//! a close-cursors piggyback attached to its next request.

use indexmap::IndexMap;
use std::time::Instant;

use crate::statement::Statement;

/// Wrapper for a cached statement with usage tracking
#[derive(Debug)]
struct CachedStatement {
    /// The cached statement with cursor_id and metadata
    statement: Statement,
    /// Whether the statement is currently in use
    in_use: bool,
    /// When this statement was last used
    last_used: Instant,
}

impl CachedStatement {
    fn new(statement: Statement) -> Self {
        Self {
            statement,
            in_use: false,
            last_used: Instant::now(),
        }
    }

    fn touch(&mut self) {
        self.last_used = Instant::now();
    }
}

/// Client-side statement cache using LRU eviction
///
/// The cache stores prepared statements keyed by their SQL text.
/// When a statement is retrieved from cache, its cursor ID is preserved,
/// allowing Oracle to skip parsing and use the cached server cursor.
///
/// # Example
///
/// ```ignore
/// // Statement caching is automatic when enabled via config
/// let mut config = Config::new("localhost", 1521, "FREEPDB1", "user", "pass");
/// config.set_stmtcachesize(20);  // Enable with 20 statement cache
///
/// let conn = Connection::connect_with_config(config).await?;
///
/// // First call: parses SQL, gets cursor_id from Oracle
/// conn.query("SELECT * FROM users WHERE id = :1", &[Value::Integer(1)]).await?;
///
/// // Second call: reuses cached cursor, no re-parsing!
/// conn.query("SELECT * FROM users WHERE id = :1", &[Value::Integer(2)]).await?;
/// ```
#[derive(Debug)]
pub struct StatementCache {
    /// The cache using IndexMap for O(1) lookup + LRU ordering
    cache: IndexMap<String, CachedStatement>,
    /// Maximum number of statements to cache
    max_size: usize,
    /// Server cursor ids waiting to be closed with the next request
    cursors_to_close: Vec<u16>,
}

impl StatementCache {
    /// Create a new statement cache with the given maximum size
    ///
    /// A size of 0 effectively disables caching.
    pub fn new(max_size: usize) -> Self {
        Self {
            cache: IndexMap::with_capacity(max_size),
            max_size,
            cursors_to_close: Vec::new(),
        }
    }

    /// Get a statement from the cache, if available
    ///
    /// Returns a clone of the cached statement with preserved cursor_id and metadata.
    /// If the cached statement is already in use, returns a fresh statement.
    /// Updates LRU ordering on hit.
    pub fn get(&mut self, sql: &str) -> Option<Statement> {
        if self.max_size == 0 {
            return None;
        }

        // Check if we have this SQL cached
        if let Some(cached) = self.cache.get_mut(sql) {
            cached.touch();

            if cached.in_use {
                // Statement is in use - return a fresh statement
                // The caller will get a new cursor from Oracle
                tracing::trace!(sql = sql, "Statement cache hit but in use, returning fresh");
                return None;
            }

            // Mark as in use and return a clone for reuse
            cached.in_use = true;
            tracing::trace!(
                sql = sql,
                cursor_id = cached.statement.cursor_id(),
                "Statement cache hit"
            );
            return Some(cached.statement.clone_for_reuse());
        }

        tracing::trace!(sql = sql, "Statement cache miss");
        None
    }

    /// Store a statement in the cache
    ///
    /// Returns `true` if the cache took ownership of the statement's cursor.
    /// When it returns `false` the caller still owns the cursor, and should
    /// queue it with [`add_cursor_to_close`](Self::add_cursor_to_close) once it
    /// is no longer needed.
    ///
    /// DDL statements and statements without a cursor are never cached. If an
    /// entry for the same SQL is in use, it is left alone. If an idle entry for
    /// the same SQL holds a different cursor, that cursor is queued for closing.
    /// If the cache is full, the least recently used idle statement is evicted
    /// and its cursor queued for closing.
    pub fn put(&mut self, sql: String, statement: Statement) -> bool {
        if self.max_size == 0 {
            return false;
        }

        // Never cache DDL statements (CREATE, ALTER, DROP, etc.)
        if statement.is_ddl() {
            tracing::trace!(sql = sql, "Not caching DDL statement");
            return false;
        }

        // Don't cache statements without a cursor_id (not yet executed)
        if statement.cursor_id() == 0 {
            tracing::trace!(sql = sql, "Not caching statement without cursor_id");
            return false;
        }

        // Check if already cached
        if let Some(cached) = self.cache.get_mut(&sql) {
            if cached.in_use {
                // Another execution owns this entry; don't clobber its cursor
                tracing::trace!(sql = sql, "Cache entry in use, not replacing");
                return false;
            }
            let old_cursor_id = cached.statement.cursor_id();
            cached.statement = statement;
            cached.touch();
            if old_cursor_id != 0 && old_cursor_id != cached.statement.cursor_id() {
                self.cursors_to_close.push(old_cursor_id);
            }
            tracing::trace!(sql = sql, "Updated existing cache entry");
            return true;
        }

        // Evict LRU entry if cache is full
        if self.cache.len() >= self.max_size && !self.evict_lru() {
            return false;
        }

        tracing::trace!(
            sql = sql,
            cursor_id = statement.cursor_id(),
            "Adding statement to cache"
        );
        self.cache.insert(sql, CachedStatement::new(statement));
        true
    }

    /// Return a statement to the cache after use
    ///
    /// This marks the statement as no longer in use so it can be reused.
    pub fn return_statement(&mut self, sql: &str) {
        if let Some(cached) = self.cache.get_mut(sql) {
            cached.in_use = false;
            tracing::trace!(sql = sql, "Statement returned to cache");
        }
    }

    /// Close the cursor of a cached statement
    ///
    /// Queues the cursor for closing on the server and resets `cursor_id` to 0,
    /// so the next execution parses again and gets a fresh cursor.
    ///
    /// Following python-oracledb's `clear_cursor`.
    pub fn mark_cursor_closed(&mut self, sql: &str) {
        if let Some(cached) = self.cache.get_mut(sql) {
            let cursor_id = cached.statement.cursor_id();
            if cursor_id != 0 {
                cached.statement.set_cursor_id(0);
                cached.statement.set_executed(false);
                self.cursors_to_close.push(cursor_id);
                tracing::trace!(sql = sql, cursor_id, "Cursor closed, queued for close");
            }
        }
    }

    /// Queue a server cursor to be closed with the next request
    pub fn add_cursor_to_close(&mut self, cursor_id: u16) {
        if cursor_id != 0 {
            self.cursors_to_close.push(cursor_id);
        }
    }

    /// Take the queued cursor ids, leaving the queue empty
    #[must_use = "dropped cursor ids are never closed on the server"]
    pub fn take_cursors_to_close(&mut self) -> Vec<u16> {
        std::mem::take(&mut self.cursors_to_close)
    }

    /// Number of cursors waiting to be closed
    #[must_use]
    pub fn pending_close_count(&self) -> usize {
        self.cursors_to_close.len()
    }

    /// Clear all cached statements
    ///
    /// Their cursors are queued for closing on the server. Use
    /// [`clear_open_cursors`](Self::clear_open_cursors) instead when the
    /// server session has changed and the cursors no longer exist.
    pub fn clear(&mut self) {
        for (_, cached) in self.cache.drain(..) {
            let cursor_id = cached.statement.cursor_id();
            if cursor_id != 0 {
                self.cursors_to_close.push(cursor_id);
            }
        }
        tracing::debug!("Statement cache cleared");
    }

    /// Forget all cached statements and queued cursors without closing them
    ///
    /// Call this when the server session changes (e.g. a DRCP session
    /// switch): the old cursor ids mean nothing to the new session.
    pub fn clear_open_cursors(&mut self) {
        self.cache.clear();
        self.cursors_to_close.clear();
        tracing::debug!("Statement cache cleared without closing cursors");
    }

    /// Get the current number of cached statements
    pub fn len(&self) -> usize {
        self.cache.len()
    }

    /// Check if the cache is empty
    pub fn is_empty(&self) -> bool {
        self.cache.is_empty()
    }

    /// Get the maximum cache size
    pub fn max_size(&self) -> usize {
        self.max_size
    }

    /// Evict the least recently used idle entry, queueing its cursor for
    /// closing. Returns `false` if every entry is in use.
    fn evict_lru(&mut self) -> bool {
        // Find the LRU entry (first entry that's not in use)
        let lru_key = self
            .cache
            .iter()
            .filter(|(_, cached)| !cached.in_use)
            .min_by_key(|(_, cached)| cached.last_used)
            .map(|(key, _)| key.clone());

        if let Some(key) = lru_key {
            if let Some(cached) = self.cache.shift_remove(&key) {
                let cursor_id = cached.statement.cursor_id();
                if cursor_id != 0 {
                    self.cursors_to_close.push(cursor_id);
                }
                tracing::trace!(sql = key, cursor_id, "Evicted LRU statement from cache");
            }
            true
        } else {
            // All statements are in use - this is rare but possible
            tracing::warn!("Statement cache full and all statements in use");
            false
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn make_test_statement(sql: &str, cursor_id: u16) -> Statement {
        let mut stmt = Statement::new(sql);
        stmt.set_cursor_id(cursor_id);
        stmt.set_executed(true);
        stmt
    }

    #[test]
    fn test_cache_basic() {
        let mut cache = StatementCache::new(5);

        // Add a statement
        let stmt = make_test_statement("SELECT 1 FROM DUAL", 100);
        cache.put("SELECT 1 FROM DUAL".to_string(), stmt);

        assert_eq!(cache.len(), 1);

        // Retrieve it
        let cached = cache.get("SELECT 1 FROM DUAL").expect("Should be cached");
        assert_eq!(cached.cursor_id(), 100);

        // Return it
        cache.return_statement("SELECT 1 FROM DUAL");
    }

    #[test]
    fn test_cache_miss() {
        let mut cache = StatementCache::new(5);
        assert!(cache.get("SELECT 1 FROM DUAL").is_none());
    }

    #[test]
    fn test_cache_disabled() {
        let mut cache = StatementCache::new(0);

        let stmt = make_test_statement("SELECT 1 FROM DUAL", 100);
        cache.put("SELECT 1 FROM DUAL".to_string(), stmt);

        assert_eq!(cache.len(), 0);
        assert!(cache.get("SELECT 1 FROM DUAL").is_none());
    }

    #[test]
    fn test_ddl_not_cached() {
        let mut cache = StatementCache::new(5);

        let mut stmt = Statement::new("CREATE TABLE test (id NUMBER)");
        stmt.set_cursor_id(100);
        cache.put("CREATE TABLE test (id NUMBER)".to_string(), stmt);

        assert_eq!(cache.len(), 0);
    }

    #[test]
    fn test_no_cursor_not_cached() {
        let mut cache = StatementCache::new(5);

        // Statement without cursor_id should not be cached
        let stmt = Statement::new("SELECT 1 FROM DUAL");
        cache.put("SELECT 1 FROM DUAL".to_string(), stmt);

        assert_eq!(cache.len(), 0);
    }

    #[test]
    fn test_lru_eviction() {
        let mut cache = StatementCache::new(3);

        // Add 3 statements
        cache.put(
            "SELECT 1 FROM DUAL".to_string(),
            make_test_statement("SELECT 1 FROM DUAL", 1),
        );
        cache.put(
            "SELECT 2 FROM DUAL".to_string(),
            make_test_statement("SELECT 2 FROM DUAL", 2),
        );
        cache.put(
            "SELECT 3 FROM DUAL".to_string(),
            make_test_statement("SELECT 3 FROM DUAL", 3),
        );

        assert_eq!(cache.len(), 3);

        // Access the first one to make it recently used
        cache.get("SELECT 1 FROM DUAL");
        cache.return_statement("SELECT 1 FROM DUAL");

        // Add a 4th - should evict "SELECT 2" (LRU)
        cache.put(
            "SELECT 4 FROM DUAL".to_string(),
            make_test_statement("SELECT 4 FROM DUAL", 4),
        );

        assert_eq!(cache.len(), 3);
        assert!(cache.get("SELECT 2 FROM DUAL").is_none()); // Evicted
        assert!(cache.get("SELECT 1 FROM DUAL").is_some()); // Still there
    }

    #[test]
    fn test_in_use_not_returned() {
        let mut cache = StatementCache::new(5);

        cache.put(
            "SELECT 1 FROM DUAL".to_string(),
            make_test_statement("SELECT 1 FROM DUAL", 100),
        );

        // Get the statement (marks it in use)
        let _ = cache.get("SELECT 1 FROM DUAL");

        // Try to get it again - should return None because it's in use
        assert!(cache.get("SELECT 1 FROM DUAL").is_none());

        // Return it
        cache.return_statement("SELECT 1 FROM DUAL");

        // Now we can get it again
        assert!(cache.get("SELECT 1 FROM DUAL").is_some());
    }

    #[test]
    fn test_clear() {
        let mut cache = StatementCache::new(5);

        cache.put(
            "SELECT 1 FROM DUAL".to_string(),
            make_test_statement("SELECT 1 FROM DUAL", 1),
        );
        cache.put(
            "SELECT 2 FROM DUAL".to_string(),
            make_test_statement("SELECT 2 FROM DUAL", 2),
        );

        assert_eq!(cache.len(), 2);

        cache.clear();

        assert_eq!(cache.len(), 0);
    }

    #[test]
    fn test_update_existing() {
        let mut cache = StatementCache::new(5);

        cache.put(
            "SELECT 1 FROM DUAL".to_string(),
            make_test_statement("SELECT 1 FROM DUAL", 100),
        );

        // Update with new cursor_id
        cache.put(
            "SELECT 1 FROM DUAL".to_string(),
            make_test_statement("SELECT 1 FROM DUAL", 200),
        );

        assert_eq!(cache.len(), 1);

        let cached = cache.get("SELECT 1 FROM DUAL").unwrap();
        assert_eq!(cached.cursor_id(), 200);

        // The replaced cursor is queued for closing
        assert_eq!(cache.take_cursors_to_close(), vec![100]);
    }

    #[test]
    fn test_eviction_queues_cursor() {
        let mut cache = StatementCache::new(1);
        assert!(cache.put("A".to_string(), make_test_statement("SELECT 1 FROM DUAL", 1)));
        assert!(cache.put("B".to_string(), make_test_statement("SELECT 2 FROM DUAL", 2)));

        assert_eq!(cache.len(), 1);
        assert_eq!(cache.take_cursors_to_close(), vec![1]);
        assert!(cache.take_cursors_to_close().is_empty());
    }

    #[test]
    fn test_put_does_not_replace_in_use_entry() {
        let mut cache = StatementCache::new(5);
        let sql = "SELECT 1 FROM DUAL";
        cache.put(sql.to_string(), make_test_statement(sql, 100));
        let _in_use = cache.get(sql).unwrap();

        // A second execution got its own cursor; the cache must not take it
        assert!(!cache.put(sql.to_string(), make_test_statement(sql, 200)));
        assert_eq!(cache.pending_close_count(), 0);

        cache.return_statement(sql);
        assert_eq!(cache.get(sql).unwrap().cursor_id(), 100);
    }

    #[test]
    fn test_full_cache_all_in_use_rejects() {
        let mut cache = StatementCache::new(1);
        cache.put("A".to_string(), make_test_statement("SELECT 1 FROM DUAL", 1));
        let _in_use = cache.get("A").unwrap();

        assert!(!cache.put("B".to_string(), make_test_statement("SELECT 2 FROM DUAL", 2)));
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.pending_close_count(), 0);
    }

    #[test]
    fn test_mark_cursor_closed_queues_and_resets() {
        let mut cache = StatementCache::new(5);
        let sql = "UPDATE t SET x = 1";
        cache.put(sql.to_string(), make_test_statement(sql, 42));

        cache.mark_cursor_closed(sql);
        assert_eq!(cache.take_cursors_to_close(), vec![42]);

        let stmt = cache.get(sql).unwrap();
        assert_eq!(stmt.cursor_id(), 0);
        assert!(!stmt.executed());

        // Closing again queues nothing
        cache.return_statement(sql);
        cache.mark_cursor_closed(sql);
        assert_eq!(cache.pending_close_count(), 0);
    }

    #[test]
    fn test_clear_queues_cursors() {
        let mut cache = StatementCache::new(5);
        cache.put("A".to_string(), make_test_statement("SELECT 1 FROM DUAL", 1));
        cache.put("B".to_string(), make_test_statement("SELECT 2 FROM DUAL", 2));

        cache.clear();
        let mut ids = cache.take_cursors_to_close();
        ids.sort_unstable();
        assert_eq!(ids, vec![1, 2]);
    }

    #[test]
    fn test_clear_open_cursors_forgets() {
        let mut cache = StatementCache::new(5);
        cache.put("A".to_string(), make_test_statement("SELECT 1 FROM DUAL", 1));
        cache.add_cursor_to_close(9);

        cache.clear_open_cursors();
        assert!(cache.is_empty());
        assert_eq!(cache.pending_close_count(), 0);
    }

    #[test]
    fn test_disabled_cache_rejects_put() {
        let mut cache = StatementCache::new(0);
        assert!(!cache.put("A".to_string(), make_test_statement("SELECT 1 FROM DUAL", 1)));
        cache.add_cursor_to_close(1);
        cache.add_cursor_to_close(0); // ignored
        assert_eq!(cache.take_cursors_to_close(), vec![1]);
    }
}
