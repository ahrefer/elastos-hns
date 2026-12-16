//! Prototype resolver mapping Handshake (HNS) names to DIDs via signed TXT records.
//! See SPEC.md for the record format and trust rules.

pub mod backend;
pub mod didkey;
pub mod dns;
pub mod name;
pub mod pins;
pub mod record;
pub mod resolver;
