//! uCIFI Smart City objects: `/3416` Outdoor Lamp Controller, `/3417` Luminaire Asset,
//! and the programming trio `/3452` Program Scheduler, `/3454` Program Function and
//! `/3457` Program Manager.
//!
//! These are ordinary LwM2M objects in the 3400 range, so the protocol layer needs no new
//! code — only definitions and the application state behind them (`CONFORMANCE.md` §11).
//!
//! # Where the definitions come from
//!
//! Resource IDs, data types, operations and object versions are taken from the uCIFI
//! object registry XML (`OpenMobileAlliance/lwm2m-registry`, BSD-3-Clause), not from the
//! Smart City ETS — the ETS's coverage tables say which resources are mandatory but never
//! say what type they are, and GEN1.2 checks the declared type of every resource. The
//! vendored copies live in `crates/slim2m-hosted/tests/ucifi-models/`, where they are also
//! what Leshan is given so its decoder can check us.
//!
//! Where this module and the backlog disagree, the registry wins and the deviation is
//! recorded. The clearest case: `/3416/0/3` Dimming level is **read-only** in the
//! registry. Brightness is changed by writing `/3416/0/1` Command; `/3` reports what the
//! lamp actually did, which is why the ETS's own SL2.2 writes `/1` and then asserts `/3`
//! is *lower* than it. A writable `/3` would be a nicer API and a false one.
//!
//! # How the types keep the objects honest
//!
//! Three deliberate constraints, each removing a way for an object to describe something
//! the device is not doing:
//!
//! | Constraint | What it prevents |
//! |---|---|
//! | [`DimmingLevel`] is 0–100 by construction | A clamp turning an out-of-range Write into a different brightness and answering 2.04 |
//! | [`TimeRule`]'s labels are *derived*, never supplied | `/3454` reporting `"noon"` for a rule that fires at sunset |
//! | [`ProgramManager`]'s counts are *computed* from the program | `/3457/0/3` reporting four program functions while one is running |
//!
//! # Scope
//!
//! Every mandatory resource of every object here is implemented. Optional resources are
//! present only where something real backs them. See `CONFORMANCE.md` §11 for the scope
//! decision, and for why fabricating an electrical measurement would be worse than
//! declaring the resource unsupported.

use crate::model::{Access, DataType, ResourceDef};

mod asset;
mod label;
mod lamp;
mod program;

#[cfg(test)]
mod tests;

pub use asset::LuminaireAsset;
pub use label::Label;
pub use lamp::{DimmingCurve, DimmingLevel, LampDriver, OutdoorLampController};
pub use program::{
    Capacities, ErrorConditions, LightingProgram, ProgramError, ProgramFunction, ProgramManager,
    ProgramScheduler, SupportedCapabilities, TimeAnchor, TimeRule, MAX_RULES,
};

/// Object IDs from the uCIFI registry.
///
/// Named rather than written inline at each `Object::id`, so the number a test asserts and
/// the number the object returns come from one place — a transposed digit in an object ID
/// is otherwise a registration that a server accepts and silently cannot decode.
pub mod registry {
    /// Outdoor Lamp Controller.
    pub const OUTDOOR_LAMP_CONTROLLER: u16 = 3416;
    /// Luminaire Asset.
    pub const LUMINAIRE_ASSET: u16 = 3417;
    /// Program Scheduler.
    pub const PROGRAM_SCHEDULER: u16 = 3452;
    /// Program Function.
    pub const PROGRAM_FUNCTION: u16 = 3454;
    /// Program Manager.
    pub const PROGRAM_MANAGER: u16 = 3457;
}

/// Shorthand for a single-instance resource definition, so the tables read as tables.
const fn def(id: u16, access: Access, ty: DataType) -> ResourceDef {
    ResourceDef {
        id,
        access,
        multiple: false,
        ty,
    }
}

/// Shorthand for a multiple-instance resource definition.
const fn def_multiple(id: u16, access: Access, ty: DataType) -> ResourceDef {
    ResourceDef {
        id,
        access,
        multiple: true,
        ty,
    }
}
