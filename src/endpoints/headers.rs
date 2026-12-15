//! Headers added to every response that does not set them itself: `X-Content-Type-Options:
//! nosniff`, and `Content-Type: text/plain; charset=utf-8` on the plain-text answers (MAIR-262).
//! Served by `mairie360_api_lib` since MAIR-1245.

pub use mairie360_api_lib::headers::default_headers;
