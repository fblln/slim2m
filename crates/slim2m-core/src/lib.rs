//! Sans-I/O LwM2M client core.
//!
//! This crate contains **no I/O and no allocation**. Its optional format dependencies
//! are also `no_std` and allocation-free. It is a pure
//! state machine plus a data model: you feed it events and byte slices, it tells you
//! what to transmit and when to wake it up again. Sockets, DTLS, timers and storage
//! live in the host layer (`slim2m-hosted`) or in your firmware.
//!
//! See `ARCHITECTURE.md` for the design rationale, and in particular
//! §3 for why the core owns no buffers.
//!
//! # Status
//!
//! CoAP framing, registration, request dispatch and SenML CBOR are present. Operations
//! that are not yet implemented return explicit protocol errors; see `CONFORMANCE.md`.
//!
//! # Provenance
//!
//! Written against the public OMA specifications (LwM2M Core 1.2.2, Transport
//! Bindings 1.2.2). Not derived from any existing implementation — see ARCHITECTURE.md §1.2
//! for why that keeps these crates `MIT OR Apache-2.0`, and §1.6 for how the design compares.

#![no_std]
#![deny(missing_docs)]

pub mod access;
#[cfg(feature = "smart-city")]
pub mod astro;
pub mod attr;
pub mod binding;
pub mod blockwise;
#[cfg(feature = "cbor")]
pub mod cbor_value;
pub mod coap;
pub mod endpoint;
pub mod exchange;
pub mod exec;
#[cfg(all(feature = "fota", feature = "objects"))]
pub mod firmware;
pub mod format;
pub mod link;
#[cfg(feature = "cbor")]
pub mod lwm2m_cbor;
pub mod machine;
pub mod model;
pub mod notification;
#[cfg(feature = "objects")]
pub mod objects;
pub mod path;
pub mod register;
pub mod response;
#[cfg(feature = "cbor")]
pub mod senml;
#[cfg(feature = "json")]
pub mod senml_json;
#[cfg(feature = "smart-city")]
pub mod smartcity;
pub mod tlv;

pub use access::{
    AccessControl, AccessControlObject, AclStore, AclTable, Rights, ServerId, SingleServer, Target,
};
pub use attr::{AttrTable, Attributes};
pub use coap::{Encoder, Message, Type};
#[cfg(feature = "cbor")]
pub use endpoint::BootstrapPackRecord;
pub use endpoint::{Destination, Emit, Endpoint, TransportSecurity};
pub use exchange::{Dedup, Retransmit, Retransmitter, Seen};
pub use exec::Arguments;
pub use format::{negotiate, ContentFormat};
pub use link::{Link, LinkList, LinkReader, Writer};
pub use machine::{Action, Client, Input, Policy, State, Step};
pub use model::{check_access, DataType, Object, ObjectVersion, Operation, ResourceValue};
pub use notification::{HistoricalNotification, NotificationStore, MAX_HISTORICAL_PATHS};
pub use path::Path;
pub use register::{Binding, RegisterParams, UpdateParams, Version};
pub use response::{error_for, success_for, Code, RegistrationOutcome};

/// Milliseconds since an arbitrary, monotonic origin.
///
/// Deliberately not a `Duration`: this must be cheap on a 16-bit MCU, and the
/// core never does calendar arithmetic. `u64` because LwM2M lifetimes are in
/// seconds and multiplying by 1000 overflows `u32` at ~49 days.
pub type Millis = u64;

/// Monotonic time source.
///
/// One method, so it is trivial to implement on bare metal from a timer tick and
/// on a host from `Instant`. Must never go backwards.
pub trait Clock {
    /// Milliseconds since an arbitrary origin. Monotonic.
    fn now(&self) -> Millis;
}

/// Random bytes, needed for CoAP message IDs, tokens and DTLS.
///
/// Fallible on purpose: on an MCU the entropy source can genuinely be unavailable
/// at boot, and silently returning predictable bytes to a DTLS handshake would be
/// a security bug rather than an inconvenience.
pub trait Rng {
    /// Fill `dest` with random bytes.
    fn fill(&mut self, dest: &mut [u8]) -> Result<(), Error>;
}

/// Non-volatile storage for the Security and Server objects, so a device does not
/// have to re-bootstrap after every power cycle.
///
/// Keyed by a small integer rather than a string to keep the MCU implementation
/// free of string handling.
pub trait Storage {
    /// Read record `key` into `dest`, returning the number of bytes read.
    fn load(&self, key: u16, dest: &mut [u8]) -> Result<usize, Error>;
    /// Write `src` as record `key`, replacing any previous contents.
    fn store(&mut self, key: u16, src: &[u8]) -> Result<(), Error>;
}

/// Errors surfaced by this crate.
///
/// Deliberately flat and `Copy`: no `source()` chain, no allocation, no formatting
/// machinery. On AVR-class targets a `Display` impl pulling in `core::fmt` is a real
/// cost (see the AVR toolchain notes §3.4), so callers map these to their
/// own reporting.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Error {
    /// A path string or byte sequence was not valid.
    Malformed,
    /// The path is syntactically valid but does not exist in the data model.
    NotFound,
    /// The operation is not permitted on this path (e.g. writing an execute-only
    /// resource). Maps to CoAP **4.05 Method Not Allowed**.
    NotAllowed,
    /// Access control denied the operation to this server. Maps to CoAP
    /// **4.01 Unauthorized**.
    ///
    /// Distinct from [`Error::NotAllowed`] because the response tables in the Transport TS
    /// distinguish them: 4.05 says "nobody may do this here", 4.01 says "you may not".
    Unauthorized,
    /// The requested or supplied content format is not supported. Maps to CoAP
    /// **4.15 Unsupported Content-Format**.
    UnsupportedFormat,
    /// A caller-supplied buffer was too small.
    BufferTooSmall,
    /// A fixed-capacity table is full. The capacity is a const generic on
    /// [`Client`], so this is a configuration error, not a transient one.
    CapacityExceeded,
    /// The value was of the wrong type for the resource.
    TypeMismatch,
    /// An entropy or clock source failed.
    ResourceUnavailable,
    /// Reached code that a later milestone will implement. Never returned from a
    /// path that is documented as complete.
    Unimplemented,
}
