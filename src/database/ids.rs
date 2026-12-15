//! Conversions between API ids (`u64`) and the `INT4` / `INT8` ids of Postgres (MAIR-422).
//!
//! An `as` cast wraps: `2^32 + 2 as i32` is `2`, so `/user/4294967298/` used to read user 2.
//! These conversions saturate instead: an id beyond the column's range becomes its maximum,
//! which no row has, so the request answers like any unknown id (`404`). Served by
//! `mairie360_api_lib` since MAIR-1245.

pub use mairie360_api_lib::database::db_interface::{
    id_from_sql, id_from_sql_i64, id_to_sql, id_to_sql_i64,
};
