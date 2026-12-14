#![deny(clippy::disallowed_types)]

mod handlers;
pub mod middlewares;
mod proxy;
pub mod utils;

pub use self::proxy::{main, routes};
