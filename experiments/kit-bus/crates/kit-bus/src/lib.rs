//! Request/response bus between kits.
//!
//! A kit registers services under a party name and calls other parties
//! through a [`BusHandle`] stamped with its own name. Services that run on
//! the host side are reached through a single byte-oriented port.

extern crate self as kit_bus;

mod bus;
mod context;
mod error;
mod router_service;

/// Generated from `worldid/bus/v1`.
pub mod proto {
    include!(concat!(env!("OUT_DIR"), "/worldid.bus.v1.rs"));
}

pub use async_trait::async_trait;
pub use bus::{Bus, BusHandle, Handler, Requirement, Sink, ROUTER_PARTY};
pub use context::Context;
pub use error::{decode, encode, BusError};
pub use proto::Code;
