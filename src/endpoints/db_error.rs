//! Database failures seen by the handlers (MAIR-421).
//!
//! [`classify`] sorts an `ApiLibError` by what the client can do about it ([`DbFailure`]: `409`,
//! `404`, `400`, `503` or `500`) and [`log`] also writes the cause through `tracing`, so a `500`
//! always has an exploitable cause in the logs. Never `map_err(|_| …)` a database error. Served by
//! `mairie360_api_lib::database::db_failure` since MAIR-1245.

pub use mairie360_api_lib::database::db_failure::{
    classify_db_failure as classify, log_db_failure as log, DbFailure,
};
