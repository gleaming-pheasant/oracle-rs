//! Parsing of TTC server responses (crate-private).
//!
//! Everything here is a pure function of the received bytes, which makes it
//! testable without a server and lets the transport re-run a parser when a
//! response turns out to span more than one packet.

pub(crate) mod decode;
pub(crate) mod describe;
pub(crate) mod error_info;
pub(crate) mod response;
