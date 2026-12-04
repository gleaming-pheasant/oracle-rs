//! Rows of query results.

use std::sync::Arc;

use crate::error::{Error, Result};
pub use crate::value::Value;
use crate::value::FromSql;

/// Something that identifies a column in a [`Row`]: a zero-based index, or a
/// (case-insensitive) column name.
pub trait RowIndex: sealed::Sealed {
    /// Resolve to a zero-based column index.
    ///
    /// # Errors
    ///
    /// Returns an error if the column does not exist.
    fn index(&self, row: &Row) -> Result<usize>;
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for usize {}
    impl Sealed for &str {}
    impl Sealed for String {}
}

impl RowIndex for usize {
    fn index(&self, row: &Row) -> Result<usize> {
        if *self < row.len() {
            Ok(*self)
        } else {
            Err(Error::ColumnIndexOutOfRange {
                index: *self,
                len: row.len(),
            })
        }
    }
}

impl RowIndex for &str {
    fn index(&self, row: &Row) -> Result<usize> {
        row.column_index(self)
            .ok_or_else(|| Error::ColumnNotFound((*self).to_string()))
    }
}

impl RowIndex for String {
    fn index(&self, row: &Row) -> Result<usize> {
        self.as_str().index(row)
    }
}

/// A row of data from a query result.
///
/// Use [`Row::get`] for typed access by column index (0-based) or name:
///
/// ```rust,no_run
/// # async fn example(conn: oracle_rs::Connection) -> oracle_rs::Result<()> {
/// let result = conn.query("SELECT id, name, salary FROM employees", &[]).await?;
/// for row in &result {
///     let id: i64 = row.get(0)?;
///     let name: &str = row.get("NAME")?;          // borrowed, no allocation
///     let salary: Option<f64> = row.get("salary")?; // NULL-able
///     println!("{id}: {name} {salary:?}");
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Default)]
pub struct Row {
    values: Vec<Value>,
    /// Column names, shared between all rows of a result set.
    column_names: Option<Arc<[String]>>,
}

impl Row {
    /// Create a new row with values
    #[must_use]
    pub fn new(values: Vec<Value>) -> Self {
        Self {
            values,
            column_names: None,
        }
    }

    /// Create a new row with values and column names
    #[must_use]
    pub fn with_names(values: Vec<Value>, names: impl Into<Arc<[String]>>) -> Self {
        Self {
            values,
            column_names: Some(names.into()),
        }
    }

    /// Get the number of columns in this row
    #[must_use]
    pub fn len(&self) -> usize {
        self.values.len()
    }

    /// Check if the row is empty
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// Get a column converted to `T`.
    ///
    /// `T` may borrow from the row: `row.get::<&str, _>(0)` does not allocate.
    ///
    /// # Errors
    ///
    /// Returns an error if the column does not exist, the value is NULL and `T`
    /// is not an `Option`, or the value cannot be converted to `T`.
    pub fn get<'a, T: FromSql<'a>>(&'a self, index: impl RowIndex) -> Result<T> {
        let i = index.index(self)?;
        T::from_sql(&self.values[i])
    }

    /// Get the raw value of a column by index
    #[must_use]
    pub fn value(&self, index: usize) -> Option<&Value> {
        self.values.get(index)
    }

    /// Get a value by column name (case-insensitive)
    #[must_use]
    pub fn get_by_name(&self, name: &str) -> Option<&Value> {
        self.values.get(self.column_index(name)?)
    }

    /// Position of the named column (case-insensitive)
    #[must_use]
    pub fn column_index(&self, name: &str) -> Option<usize> {
        self.column_names
            .as_deref()?
            .iter()
            .position(|n| n.eq_ignore_ascii_case(name))
    }

    /// Column names, if known
    #[must_use]
    pub fn column_names(&self) -> Option<&[String]> {
        self.column_names.as_deref()
    }

    /// Get all values as a slice
    #[must_use]
    pub fn values(&self) -> &[Value] {
        &self.values
    }

    /// Consume the row and return the values
    #[must_use]
    pub fn into_values(self) -> Vec<Value> {
        self.values
    }

    /// Try to get a string value by index (no allocation)
    #[must_use]
    pub fn get_string(&self, index: usize) -> Option<&str> {
        self.get::<Option<&str>>(index).ok().flatten()
    }

    /// Try to get an integer value by index
    #[must_use]
    pub fn get_i64(&self, index: usize) -> Option<i64> {
        self.get::<Option<i64>>(index).ok().flatten()
    }

    /// Try to get a float value by index
    #[must_use]
    pub fn get_f64(&self, index: usize) -> Option<f64> {
        self.get::<Option<f64>>(index).ok().flatten()
    }

    /// Check if a column value is NULL (missing columns count as NULL)
    #[must_use]
    pub fn is_null(&self, index: usize) -> bool {
        self.values.get(index).map_or(true, Value::is_null)
    }
}

impl std::ops::Index<usize> for Row {
    type Output = Value;

    fn index(&self, index: usize) -> &Self::Output {
        &self.values[index]
    }
}

impl<'a> IntoIterator for &'a Row {
    type Item = &'a Value;
    type IntoIter = std::slice::Iter<'a, Value>;

    fn into_iter(self) -> Self::IntoIter {
        self.values.iter()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::types::OracleNumber;

    #[test]
    fn test_row_creation() {
        let row = Row::new(vec![Value::from("test"), Value::Integer(123), Value::Null]);
        assert_eq!(row.len(), 3);
        assert!(!row.is_empty());
        assert_eq!(row.get_string(0), Some("test"));
        assert_eq!(row.get_i64(1), Some(123));
        assert!(row.is_null(2));
    }

    #[test]
    fn test_row_with_names_and_get() {
        let row = Row::with_names(
            vec![Value::Number(OracleNumber::new("1")), Value::from("hello")],
            vec!["ID".to_string(), "NAME".to_string()],
        );
        assert_eq!(row.get::<i64>("id").unwrap(), 1);
        assert_eq!(row.get::<&str>("Name").unwrap(), "hello");
        assert!(matches!(row.get::<i64>("nope"), Err(Error::ColumnNotFound(_))));
        assert!(matches!(
            row.get::<i64>(5),
            Err(Error::ColumnIndexOutOfRange { index: 5, len: 2 })
        ));
    }

    #[test]
    fn test_row_index() {
        let row = Row::new(vec![Value::Integer(42)]);
        assert!(matches!(&row[0], Value::Integer(42)));
    }
}
