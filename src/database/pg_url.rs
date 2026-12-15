//! Postgres connection URL: user, password and database name percent-encoded, so any secret works
//! (MAIR-427). Served by `mairie360_api_lib::database` since MAIR-1245.

pub use mairie360_api_lib::database::build_pg_url;
