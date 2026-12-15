//! Argon2 hashing and verification off the async workers (MAIR-474).
//!
//! An argon2id hash costs tens of milliseconds of CPU on purpose: run inline in a handler, it
//! blocks the actix worker thread and every request queued on it. [`hash`] and [`verify`] run the
//! work on actix's blocking thread pool and must be used instead of calling
//! `mairie360_api_lib::password::{hash_password, verify_password}` from async code. Served by
//! `mairie360_api_lib::password` since MAIR-1245.

pub use mairie360_api_lib::password::{
    hash_password_async as hash, verify_password_async as verify,
};
