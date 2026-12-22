//! The pure decision logic behind auth-sdk: expiry arithmetic, JWT time checks, the
//! audience rule, key encoding, the stored record layout, GUID syntax, device-flow polling,
//! and what a phone may do.
//!
//! Every function is proved with [Verus](https://github.com/verus-lang/verus) for all inputs
//! (`scripts/verus.sh`); its `ensures` clause is what is proved, and an ordinary build erases
//! it. `auth` calls these functions instead of repeating the logic. `spec/README.md` lists
//! what is proved and what is assumed.

#![forbid(unsafe_code)]
// Verus knows the plain forms; clippy's shorter ones have no specification.
#![allow(
    clippy::assign_op_pattern,
    clippy::implicit_saturating_add,
    clippy::len_zero,
    clippy::manual_range_contains
)]

pub mod pairing;
mod stored;
mod text;
mod times;

pub use stored::{decode_record, encode_record, length_prefixed};
pub use text::{field, guid, only_audience, same_hash};
pub use times::{
    absolute_expiry, jwt_times_valid, slow_down_interval, token_valid, JWT_SKEW_S,
    MAX_SERVER_INTERVAL_S, MIN_INTERVAL_S,
};

#[cfg(test)]
mod tests;
