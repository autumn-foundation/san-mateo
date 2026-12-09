//! A small statement API over an [`Exec`].
//!
//! The API has the shape of the part of `rusqlite` that `SqliteStore` uses.
//! So [`crate::DoStore`] keeps the SQL of `SqliteStore` statement for
//! statement. An [`Exec`] runs one statement: in a Worker, on the SQL
//! storage of a Durable Object.

use std::cell::Cell;
use std::fmt;
use std::sync::Arc;

/// A SQLite value.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    /// `NULL`.
    Null,
    /// An integer.
    Integer(i64),
    /// A floating point number.
    Real(f64),
    /// UTF-8 text.
    Text(String),
    /// Bytes.
    Blob(Vec<u8>),
}

/// The type of a [`Value`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Type {
    /// `NULL`.
    Null,
    /// An integer.
    Integer,
    /// A floating point number.
    Real,
    /// UTF-8 text.
    Text,
    /// Bytes.
    Blob,
}

impl Value {
    /// Returns the type of the value.
    #[must_use]
    pub const fn kind(&self) -> Type {
        match self {
            Self::Null => Type::Null,
            Self::Integer(_) => Type::Integer,
            Self::Real(_) => Type::Real,
            Self::Text(_) => Type::Text,
            Self::Blob(_) => Type::Blob,
        }
    }
}

/// An error of a statement.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The engine refused the statement. The text comes from the engine.
    #[error("{0}")]
    Engine(String),
    /// A query for one row found none.
    #[error("the query returned no rows")]
    QueryReturnedNoRows,
    /// A column value does not convert to the Rust type.
    #[error("column {0} ({1:?}) does not convert: {2}")]
    FromSqlConversionFailure(
        usize,
        Type,
        Box<dyn std::error::Error + Send + Sync + 'static>,
    ),
    /// A column has another type than the Rust type needs.
    #[error("column {0} has the type {1:?}")]
    InvalidColumnType(usize, Type),
    /// A row has no column at this index.
    #[error("no column {0}")]
    InvalidColumnIndex(usize),
    /// A parameter does not fit in a SQLite integer.
    #[error("a parameter is out of the integer range")]
    IntegerOutOfRange,
    /// The write rolls back. The store uses it inside a transaction only.
    #[error("rollback")]
    Rollback,
}

/// The result of a statement.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Runs statements on one SQLite database.
pub trait Exec: Send + Sync + 'static {
    /// Runs one statement with positional parameters (`?1`, `?2`, ...).
    /// Returns its rows.
    ///
    /// # Errors
    ///
    /// [`Error::Engine`] when the engine refuses the statement.
    fn exec(&self, sql: &str, params: &[Value]) -> Result<Vec<Vec<Value>>>;

    /// Runs a list of statements with no parameters.
    ///
    /// # Errors
    ///
    /// [`Error::Engine`] when the engine refuses a statement.
    fn exec_batch(&self, sql: &str) -> Result<()>;

    /// Runs `body` once, in one transaction. An error of `body` rolls back
    /// each write of `body` and comes back. The body is `'static`, so a
    /// JavaScript callback can hold it.
    ///
    /// # Errors
    ///
    /// The error of `body`, or [`Error::Engine`].
    fn transaction(&self, body: Box<dyn FnOnce() -> Result<()>>) -> Result<()>;
}

/// Converts a Rust value to a parameter.
pub trait ToSql {
    /// Returns the value as a parameter.
    ///
    /// # Errors
    ///
    /// [`Error::IntegerOutOfRange`] for an integer that SQLite cannot hold.
    fn to_sql(&self) -> Result<Value>;
}

impl<T: ToSql + ?Sized> ToSql for &T {
    fn to_sql(&self) -> Result<Value> {
        (**self).to_sql()
    }
}

impl<T: ToSql + ?Sized> ToSql for Box<T> {
    fn to_sql(&self) -> Result<Value> {
        (**self).to_sql()
    }
}

impl<T: ToSql> ToSql for Option<T> {
    fn to_sql(&self) -> Result<Value> {
        self.as_ref().map_or(Ok(Value::Null), ToSql::to_sql)
    }
}

impl ToSql for str {
    fn to_sql(&self) -> Result<Value> {
        Ok(Value::Text(self.to_owned()))
    }
}

impl ToSql for String {
    fn to_sql(&self) -> Result<Value> {
        Ok(Value::Text(self.clone()))
    }
}

impl ToSql for [u8] {
    fn to_sql(&self) -> Result<Value> {
        Ok(Value::Blob(self.to_vec()))
    }
}

impl ToSql for Vec<u8> {
    fn to_sql(&self) -> Result<Value> {
        Ok(Value::Blob(self.clone()))
    }
}

impl ToSql for bool {
    fn to_sql(&self) -> Result<Value> {
        Ok(Value::Integer(i64::from(*self)))
    }
}

impl ToSql for f64 {
    fn to_sql(&self) -> Result<Value> {
        Ok(Value::Real(*self))
    }
}

macro_rules! int_to_sql {
    ($($t:ty),*) => {$(
        impl ToSql for $t {
            fn to_sql(&self) -> Result<Value> {
                i64::try_from(*self)
                    .map(Value::Integer)
                    .map_err(|_| Error::IntegerOutOfRange)
            }
        }
    )*};
}

int_to_sql!(i8, i16, i32, i64, u8, u16, u32, u64, usize);

/// Converts a column value to a Rust value.
pub trait FromSql: Sized {
    /// Converts the value at column `idx`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidColumnType`] or [`Error::FromSqlConversionFailure`].
    fn from_sql(idx: usize, v: &Value) -> Result<Self>;
}

impl<T: FromSql> FromSql for Option<T> {
    fn from_sql(idx: usize, v: &Value) -> Result<Self> {
        match v {
            Value::Null => Ok(None),
            v => T::from_sql(idx, v).map(Some),
        }
    }
}

impl FromSql for String {
    fn from_sql(idx: usize, v: &Value) -> Result<Self> {
        match v {
            Value::Text(s) => Ok(s.clone()),
            v => Err(Error::InvalidColumnType(idx, v.kind())),
        }
    }
}

impl FromSql for Vec<u8> {
    fn from_sql(idx: usize, v: &Value) -> Result<Self> {
        match v {
            Value::Blob(b) => Ok(b.clone()),
            v => Err(Error::InvalidColumnType(idx, v.kind())),
        }
    }
}

impl FromSql for f64 {
    fn from_sql(idx: usize, v: &Value) -> Result<Self> {
        match v {
            Value::Real(f) => Ok(*f),
            // An integer column read as a number keeps its value up to 2^53.
            #[expect(
                clippy::cast_precision_loss,
                reason = "SQLite gives a REAL from an INTEGER in the same way"
            )]
            Value::Integer(i) => Ok(*i as Self),
            v => Err(Error::InvalidColumnType(idx, v.kind())),
        }
    }
}

impl FromSql for bool {
    fn from_sql(idx: usize, v: &Value) -> Result<Self> {
        match v {
            Value::Integer(i) => Ok(*i != 0),
            v => Err(Error::InvalidColumnType(idx, v.kind())),
        }
    }
}

macro_rules! int_from_sql {
    ($($t:ty),*) => {$(
        impl FromSql for $t {
            fn from_sql(idx: usize, v: &Value) -> Result<Self> {
                match v {
                    Value::Integer(i) => <$t>::try_from(*i)
                        .map_err(|e| Error::FromSqlConversionFailure(idx, Type::Integer, Box::new(e))),
                    v => Err(Error::InvalidColumnType(idx, v.kind())),
                }
            }
        }
    )*};
}

int_from_sql!(i8, i16, i32, i64, u8, u16, u32, u64, usize);

/// The `rusqlite` path of [`Type`].
pub mod types {
    pub use super::Type;
}

/// A list of parameters.
pub trait Params {
    /// Returns the parameters as values.
    ///
    /// # Errors
    ///
    /// The error of a [`ToSql`] conversion.
    fn values(self) -> Result<Vec<Value>>;
}

impl Params for &[&dyn ToSql] {
    fn values(self) -> Result<Vec<Value>> {
        self.iter().map(ToSql::to_sql).collect()
    }
}

impl Params for Vec<&dyn ToSql> {
    fn values(self) -> Result<Vec<Value>> {
        self.iter().map(ToSql::to_sql).collect()
    }
}

impl<T: ToSql, const N: usize> Params for [T; N] {
    fn values(self) -> Result<Vec<Value>> {
        self.iter().map(ToSql::to_sql).collect()
    }
}

/// Parameters from an iterator. See [`params_from_iter`].
#[derive(Debug)]
pub struct ParamsFromIter<I>(I);

impl<I> Params for ParamsFromIter<I>
where
    I: IntoIterator,
    I::Item: ToSql,
{
    fn values(self) -> Result<Vec<Value>> {
        self.0.into_iter().map(|v| v.to_sql()).collect()
    }
}

/// Makes parameters from an iterator.
pub const fn params_from_iter<I>(iter: I) -> ParamsFromIter<I>
where
    I: IntoIterator,
    I::Item: ToSql,
{
    ParamsFromIter(iter)
}

/// Makes a parameter list from values of different types.
#[macro_export]
macro_rules! params {
    () => {
        &[] as &[&dyn $crate::sql::ToSql]
    };
    ($($v:expr),+ $(,)?) => {
        &[$(&$v as &dyn $crate::sql::ToSql),+] as &[&dyn $crate::sql::ToSql]
    };
}

pub use params;

/// One row of a result.
#[derive(Debug)]
pub struct Row<'a> {
    values: &'a [Value],
}

/// The index of a column.
pub trait RowIndex {
    /// Returns the index.
    fn index(&self) -> usize;
}

impl RowIndex for usize {
    fn index(&self) -> usize {
        *self
    }
}

impl Row<'_> {
    /// Returns the value of column `idx`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidColumnIndex`], or the error of the conversion.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "the shape of rusqlite, so the statements of SqliteStore stay as they are"
    )]
    pub fn get<I: RowIndex, T: FromSql>(&self, idx: I) -> Result<T> {
        let idx = idx.index();
        let v = self.values.get(idx).ok_or(Error::InvalidColumnIndex(idx))?;
        T::from_sql(idx, v)
    }
}

/// Turns "no rows" into `None`.
pub trait OptionalExtension<T> {
    /// Returns `Ok(None)` for [`Error::QueryReturnedNoRows`].
    ///
    /// # Errors
    ///
    /// Each other error.
    fn optional(self) -> Result<Option<T>>;
}

impl<T> OptionalExtension<T> for Result<T> {
    fn optional(self) -> Result<Option<T>> {
        match self {
            Ok(v) => Ok(Some(v)),
            Err(Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e),
        }
    }
}

/// A handle to the database for one operation.
pub struct Connection {
    exec: Arc<dyn Exec>,
    /// A write opened a transaction with [`write_tx`].
    tx_open: Cell<bool>,
    /// The transaction of [`write_tx`] has committed.
    committed: Cell<bool>,
}

impl fmt::Debug for Connection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connection").finish_non_exhaustive()
    }
}

impl Connection {
    /// Makes a handle for one operation.
    pub(crate) fn new(exec: Arc<dyn Exec>) -> Self {
        Self {
            exec,
            tx_open: Cell::new(false),
            committed: Cell::new(false),
        }
    }

    /// Returns `true` when a transaction opened and did not commit. Then
    /// the operation must roll back, as a dropped `rusqlite` transaction
    /// does.
    pub(crate) const fn must_roll_back(&self) -> bool {
        self.tx_open.get() && !self.committed.get()
    }

    /// Runs one statement. Returns the number of rows that it changed.
    ///
    /// # Errors
    ///
    /// The error of the engine or of a parameter.
    pub fn execute<P: Params>(&self, sql: &str, params: P) -> Result<usize> {
        self.exec.exec(sql, &params.values()?)?;
        let rows = self.exec.exec("SELECT changes()", &[])?;
        match rows.first().and_then(|r| r.first()) {
            Some(Value::Integer(n)) => usize::try_from(*n)
                .map_err(|e| Error::FromSqlConversionFailure(0, Type::Integer, Box::new(e))),
            _ => Err(Error::Engine("changes() gave no count".to_owned())),
        }
    }

    /// Runs a list of statements with no parameters.
    ///
    /// # Errors
    ///
    /// The error of the engine.
    pub fn execute_batch(&self, sql: &str) -> Result<()> {
        self.exec.exec_batch(sql)
    }

    /// Runs a query and maps its first row.
    ///
    /// # Errors
    ///
    /// [`Error::QueryReturnedNoRows`] for no row, or the error of the
    /// engine or of `f`.
    pub fn query_row<T, P, F>(&self, sql: &str, params: P, f: F) -> Result<T>
    where
        P: Params,
        F: FnOnce(&Row<'_>) -> Result<T>,
    {
        let rows = self.exec.exec(sql, &params.values()?)?;
        let first = rows.first().ok_or(Error::QueryReturnedNoRows)?;
        f(&Row { values: first })
    }

    /// Prepares a statement.
    ///
    /// # Errors
    ///
    /// None. The engine checks the statement when it runs.
    pub fn prepare(&self, sql: &str) -> Result<Statement<'_>> {
        Ok(Statement {
            conn: self,
            sql: sql.to_owned(),
        })
    }
}

/// A statement of a [`Connection`].
#[derive(Debug)]
pub struct Statement<'c> {
    conn: &'c Connection,
    sql: String,
}

impl Statement<'_> {
    /// Runs the query and maps each row.
    ///
    /// # Errors
    ///
    /// The error of the engine or of a parameter. The error of `f` comes in
    /// the item of its row.
    pub fn query_map<T, P, F>(
        &mut self,
        params: P,
        mut f: F,
    ) -> Result<std::vec::IntoIter<Result<T>>>
    where
        P: Params,
        F: FnMut(&Row<'_>) -> Result<T>,
    {
        let rows = self.conn.exec.exec(&self.sql, &params.values()?)?;
        let out: Vec<Result<T>> = rows.iter().map(|r| f(&Row { values: r })).collect();
        Ok(out.into_iter())
    }
}

/// A write transaction. A [`Connection`] runs each write in a
/// transaction. This handle marks the commit: a write that returns without
/// [`Tx::commit`] rolls back.
#[derive(Debug)]
pub struct Tx<'c> {
    conn: &'c Connection,
}

impl Tx<'_> {
    /// Commits at the end of the operation.
    ///
    /// # Errors
    ///
    /// None. The commit runs when the operation ends.
    pub fn commit(self) -> Result<()> {
        self.conn.committed.set(true);
        Ok(())
    }
}

impl std::ops::Deref for Tx<'_> {
    type Target = Connection;

    fn deref(&self) -> &Connection {
        self.conn
    }
}

/// Opens the transaction of a write. See [`Tx`].
///
/// # Errors
///
/// None.
pub fn write_tx(c: &mut Connection) -> Result<Tx<'_>> {
    c.tx_open.set(true);
    c.committed.set(false);
    Ok(Tx { conn: c })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integers_out_of_range_are_refused() {
        assert!(matches!(u64::MAX.to_sql(), Err(Error::IntegerOutOfRange)));
        assert_eq!(7_u32.to_sql().unwrap(), Value::Integer(7));
        assert_eq!(true.to_sql().unwrap(), Value::Integer(1));
        assert_eq!(None::<i64>.to_sql().unwrap(), Value::Null);
        assert_eq!("a".to_sql().unwrap(), Value::Text("a".to_owned()));
    }

    #[test]
    fn rows_convert_and_check_types() {
        let values = vec![
            Value::Integer(3),
            Value::Text("t".to_owned()),
            Value::Null,
            Value::Integer(-1),
        ];
        let r = Row { values: &values };
        assert_eq!(r.get::<_, i64>(0).unwrap(), 3);
        assert!(r.get::<_, bool>(0).unwrap());
        assert_eq!(r.get::<_, String>(1).unwrap(), "t");
        assert_eq!(r.get::<_, Option<String>>(2).unwrap(), None);
        assert!(matches!(
            r.get::<_, i64>(1),
            Err(Error::InvalidColumnType(1, Type::Text))
        ));
        assert!(matches!(
            r.get::<_, u32>(3),
            Err(Error::FromSqlConversionFailure(3, Type::Integer, _))
        ));
        assert!(matches!(
            r.get::<_, i64>(9),
            Err(Error::InvalidColumnIndex(9))
        ));
    }

    #[test]
    fn params_take_mixed_types() {
        let id = String::from("x");
        let p = params![id, 5_i64, None::<String>, false];
        assert_eq!(
            p.values().unwrap(),
            vec![
                Value::Text("x".to_owned()),
                Value::Integer(5),
                Value::Null,
                Value::Integer(0)
            ]
        );
        assert!(params![].values().unwrap().is_empty());
        let it = params_from_iter(vec![1_i64, 2]);
        assert_eq!(
            it.values().unwrap(),
            vec![Value::Integer(1), Value::Integer(2)]
        );
    }

    #[test]
    fn optional_maps_only_no_rows() {
        assert_eq!(
            Err::<i32, _>(Error::QueryReturnedNoRows)
                .optional()
                .unwrap(),
            None
        );
        assert!(Err::<i32, _>(Error::Rollback).optional().is_err());
        assert_eq!(Ok::<_, Error>(1).optional().unwrap(), Some(1));
    }
}
