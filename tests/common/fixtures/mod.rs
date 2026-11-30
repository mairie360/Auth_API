//! Query views of the business API the tests need to set their data up: this API never creates an
//! account nor revokes a session by its token, but its routes are tested on accounts and sessions
//! in those states.
#![allow(dead_code, unused_imports)]

mod get_active_session_ids;
mod get_user_id;
mod register;
mod revoke_session_by_token;

pub use get_active_session_ids::*;
pub use get_user_id::*;
pub use register::*;
pub use revoke_session_by_token::*;
