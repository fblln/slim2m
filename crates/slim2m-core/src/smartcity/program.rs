//! A lighting program, and the three uCIFI objects that describe it: `/3452` Program
//! Scheduler, `/3454` Program Function and `/3457` Program Manager.
//!
//! # One program, three views
//!
//! The three objects are not three pieces of state. They are three *views* of one
//! [`LightingProgram`], and they borrow it rather than copying anything out of it. That is
//! the whole design: `/3454`'s Time Input Array is rendered from the same rules the lamp
//! is driven by, and `/3457`'s "current number of Program Functions" is counted from the
//! same slice, so there is no arrangement of writes that makes the objects describe a
//! program the device is not running.
//!
//! The alternative — three objects with their own fields, kept in step by the application
//! — was what this replaced. It let a server read a schedule that had never run.

use crate::astro::{sun_events, Coordinates};
use crate::model::{Access, DataType, Object, ObjectVersion, ResourceDef, ResourceValue};
use crate::{Error, Path};

use super::label::Label;
use super::lamp::{DimmingLevel, OutdoorLampController};
use super::{def, def_multiple, registry};

/// Seconds in a day.
const DAY_S: i64 = 86_400;

/// Most rules one program may hold.
///
/// The ceiling exists because resource-instance IDs are exposed from a fixed table (the
/// core owns no buffers), so an array longer than the table could not be reported. Rather
/// than truncate the report — a silent cap, which reads as "that is the whole program"
/// — [`LightingProgram::new`] refuses to build one.
pub const MAX_RULES: usize = 32;

/// Resource-instance IDs, ascending. Sliced to length; never built at run time.
const INSTANCE_IDS: &[u16; MAX_RULES] = &[
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
    26, 27, 28, 29, 30, 31,
];

/// When a rule fires.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TimeAnchor {
    /// A wall-clock time, as seconds after midnight UTC.
    Clock {
        /// Seconds after midnight. Must be under a day; [`TimeRule::new`] enforces it.
        after_midnight_s: u32,
    },
    /// Relative to sunrise at the program's coordinates.
    Sunrise {
        /// Offset in seconds; negative is before sunrise.
        offset_s: i32,
    },
    /// Relative to sunset at the program's coordinates.
    Sunset {
        /// Offset in seconds; negative is before sunset.
        offset_s: i32,
    },
}

impl TimeAnchor {
    /// How this anchor appears in `/3454/0/4` Time Input Array.
    const fn label(self) -> Label {
        match self {
            TimeAnchor::Clock { after_midnight_s } => Label::clock(after_midnight_s),
            TimeAnchor::Sunrise { offset_s } => Label::anchored("sunrise", offset_s),
            TimeAnchor::Sunset { offset_s } => Label::anchored("sunset", offset_s),
        }
    }
}

/// One step of a lighting program: at this moment, drive the lamp to this level.
///
/// The labels `/3454` reports are *derived* at construction, not supplied — see [`Label`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TimeRule {
    at: TimeAnchor,
    level: DimmingLevel,
    input_label: Label,
    output_label: Label,
}

impl TimeRule {
    /// A rule, or `None` if the anchor is not a time of day.
    ///
    /// The only way a rule is built, so a `TimeRule` in hand is a proof that its clock
    /// anchor is inside a day and that its two labels describe its own contents.
    pub const fn new(at: TimeAnchor, level: DimmingLevel) -> Option<TimeRule> {
        if let TimeAnchor::Clock { after_midnight_s } = at {
            if after_midnight_s >= DAY_S as u32 {
                return None;
            }
        }
        Some(TimeRule {
            at,
            level,
            input_label: at.label(),
            output_label: Label::decimal(level.percent() as u32),
        })
    }

    /// When this rule fires.
    pub const fn at(&self) -> TimeAnchor {
        self.at
    }

    /// The command this rule applies.
    pub const fn level(&self) -> DimmingLevel {
        self.level
    }

    /// This rule's `/3454/0/4` Time Input Array entry.
    pub fn input_label(&self) -> &str {
        self.input_label.as_str()
    }

    /// This rule's `/3454/0/5` Time Output Array entry.
    pub fn output_label(&self) -> &str {
        self.output_label.as_str()
    }
}

/// Why a program could not be built.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ProgramError {
    /// More than [`MAX_RULES`] rules; the instance table could not report them all.
    TooManyRules,
    /// More than [`MAX_RULES`] entries in a scheduler's output array, for the same reason.
    TooManyOutputs,
}

/// A lighting program: an ordered set of rules evaluated against the local sun.
///
/// Rules are borrowed, so the program costs no RAM beyond the slice the application
/// already owns and can live entirely in flash.
pub struct LightingProgram<'a> {
    rules: &'a [TimeRule],
    at: Coordinates,
}

impl<'a> LightingProgram<'a> {
    /// A program running `rules` at `at`.
    pub const fn new(rules: &'a [TimeRule], at: Coordinates) -> Result<Self, ProgramError> {
        if rules.len() > MAX_RULES {
            return Err(ProgramError::TooManyRules);
        }
        Ok(Self { rules, at })
    }

    /// The rules, in the order they were given.
    pub const fn rules(&self) -> &'a [TimeRule] {
        self.rules
    }

    /// Where the luminaire is.
    pub const fn coordinates(&self) -> Coordinates {
        self.at
    }

    /// The level this program calls for at `now_s`.
    ///
    /// The rule in force is the latest one at or before `now_s`. If none has fired yet
    /// today, the last rule of the *previous* day is still in force — which is the whole
    /// point of a streetlight program: at 02:00 the lamp is running on last evening's
    /// sunset rule, not on nothing. It is also what makes a cold boot at any hour correct
    /// without waiting for the next rule, which may be twenty hours away.
    ///
    /// Returns `None` only when no rule has ever fired. A polar day where the sun does not
    /// cross the horizon simply drops the sun-anchored rules for that day; clock rules
    /// still fire, and a program of only sun rules correctly reports nothing to do rather
    /// than inventing a sunset.
    pub fn level_at(&self, now_s: i64) -> Option<DimmingLevel> {
        let mut best: Option<(i64, DimmingLevel)> = None;
        // Yesterday and today, so a rule that fired before midnight is still in force.
        for day in [now_s - DAY_S, now_s] {
            for rule in self.rules {
                let Some(at) = self.resolve(rule.at, day) else {
                    continue;
                };
                if at <= now_s && best.is_none_or(|(best_at, _)| at >= best_at) {
                    best = Some((at, rule.level));
                }
            }
        }
        best.map(|(_, level)| level)
    }

    /// Absolute Unix time of one anchor on the solar day containing `day_s`.
    fn resolve(&self, anchor: TimeAnchor, day_s: i64) -> Option<i64> {
        match anchor {
            TimeAnchor::Clock { after_midnight_s } => {
                Some(day_s - day_s.rem_euclid(DAY_S) + after_midnight_s as i64)
            }
            TimeAnchor::Sunrise { offset_s } => {
                Some(sun_events(day_s, self.at).ok()?.sunrise_s + offset_s as i64)
            }
            TimeAnchor::Sunset { offset_s } => {
                Some(sun_events(day_s, self.at).ok()?.sunset_s + offset_s as i64)
            }
        }
    }

    /// Drive `lamp` to whatever this program calls for at `now_s`.
    ///
    /// Idempotent: once the lamp is where the program wants it this costs one comparison,
    /// so an application can run it from its main loop rather than maintaining its own
    /// edge detection.
    pub fn apply(&self, now_s: i64, lamp: &mut OutdoorLampController<'_>) -> Result<(), Error> {
        match self.level_at(now_s) {
            Some(level) if level != lamp.last_command() => lamp.command(level),
            _ => Ok(()),
        }
    }

    /// Instance IDs covering this program's rules.
    fn rule_instances(&self) -> &'static [u16] {
        // `new` bounds the slice at MAX_RULES, so this cannot truncate.
        &INSTANCE_IDS[..self.rules.len()]
    }
}

/// `/3452` Program Scheduler (registry object version 1.0).
///
/// Mandatory resources `/1` State, `/2` Priority, `/4` Program Function, `/6` Output
/// Instances and `/7` Output Targets. State and Priority are writable scalars the server
/// genuinely owns; the two arrays are read views over the caller's wiring — see
/// `CONFORMANCE.md` §11 for why arrays a server can rewrite are not offered rather than
/// being offered and ignored.
pub struct ProgramScheduler<'a> {
    state: bool,
    priority: i64,
    program_function: i64,
    output_instances: &'a [&'a str],
    output_targets: &'a [&'a str],
}

impl<'a> ProgramScheduler<'a> {
    /// An active schedule driving `output_targets` on `output_instances`.
    ///
    /// Fallible for the same reason [`LightingProgram::new`] is: the instance table is
    /// fixed, so an array longer than [`MAX_RULES`] could not be reported in full. Checking
    /// here rather than clamping at read time means there is no truncation branch to get
    /// wrong — the object either describes every output it has, or does not exist.
    pub const fn new(
        program_function: i64,
        output_instances: &'a [&'a str],
        output_targets: &'a [&'a str],
    ) -> Result<Self, ProgramError> {
        if output_instances.len() > MAX_RULES || output_targets.len() > MAX_RULES {
            return Err(ProgramError::TooManyOutputs);
        }
        Ok(Self {
            state: true,
            priority: 0,
            program_function,
            output_instances,
            output_targets,
        })
    }

    /// Whether the schedule is active.
    pub const fn is_active(&self) -> bool {
        self.state
    }

    /// Precedence when several schedules target the same output.
    pub const fn priority(&self) -> i64 {
        self.priority
    }
}

const SCHEDULER_RESOURCES: &[ResourceDef] = &[
    def(1, Access::RW, DataType::Boolean),        // State
    def(2, Access::RW, DataType::Integer),        // Priority
    def(4, Access::R, DataType::Integer),         // Program Function
    def_multiple(6, Access::R, DataType::String), // Output Instances
    def_multiple(7, Access::R, DataType::String), // Output Targets
];

/// Read one entry of a borrowed string array as a resource instance.
fn read_array<'a>(array: &'a [&'a str], path: Path) -> Result<ResourceValue<'a>, Error> {
    let index = path.resource_instance().ok_or(Error::NotFound)? as usize;
    array
        .get(index)
        .map(|entry| ResourceValue::Str(entry))
        .ok_or(Error::NotFound)
}

impl Object for ProgramScheduler<'_> {
    fn id(&self) -> u16 {
        registry::PROGRAM_SCHEDULER
    }

    fn instances(&self) -> &[u16] {
        &[0]
    }

    fn resources(&self) -> &[ResourceDef] {
        SCHEDULER_RESOURCES
    }

    fn read(&self, path: Path) -> Result<ResourceValue<'_>, Error> {
        match path.resource() {
            Some(1) => Ok(ResourceValue::Bool(self.state)),
            Some(2) => Ok(ResourceValue::Int(self.priority)),
            Some(4) => Ok(ResourceValue::Int(self.program_function)),
            Some(6) => read_array(self.output_instances, path),
            Some(7) => read_array(self.output_targets, path),
            _ => Err(Error::NotFound),
        }
    }

    fn write(&mut self, path: Path, value: ResourceValue<'_>) -> Result<(), Error> {
        match (path.resource(), value) {
            (Some(1), ResourceValue::Bool(state)) => {
                self.state = state;
                Ok(())
            }
            (Some(2), ResourceValue::Int(priority)) => {
                self.priority = priority;
                Ok(())
            }
            (Some(1 | 2), _) => Err(Error::TypeMismatch),
            _ => Err(Error::NotAllowed),
        }
    }

    fn resource_instances(&self, path: Path) -> &[u16] {
        match path.resource() {
            // `new` bounds both arrays at MAX_RULES, so neither slice can be out of range.
            Some(6) => &INSTANCE_IDS[..self.output_instances.len()],
            Some(7) => &INSTANCE_IDS[..self.output_targets.len()],
            _ => &[],
        }
    }
}

/// `/3454` Program Function (registry object version 1.0).
///
/// Mandatory resources `/4` Time Input Array and `/5` Time Output Array, which together
/// *are* the program: when something happens, and what happens. Both are rendered from the
/// [`LightingProgram`] the application is actually running, so the object cannot describe
/// a program the lamp is not following.
pub struct ProgramFunction<'a> {
    program: &'a LightingProgram<'a>,
}

impl<'a> ProgramFunction<'a> {
    /// Expose `program` as `/3454/0`.
    pub const fn new(program: &'a LightingProgram<'a>) -> Self {
        Self { program }
    }
}

const FUNCTION_RESOURCES: &[ResourceDef] = &[
    def_multiple(4, Access::R, DataType::String), // Time Input Array
    def_multiple(5, Access::R, DataType::String), // Time Output Array
];

impl Object for ProgramFunction<'_> {
    fn id(&self) -> u16 {
        registry::PROGRAM_FUNCTION
    }

    fn instances(&self) -> &[u16] {
        &[0]
    }

    fn resources(&self) -> &[ResourceDef] {
        FUNCTION_RESOURCES
    }

    fn read(&self, path: Path) -> Result<ResourceValue<'_>, Error> {
        let index = path.resource_instance().ok_or(Error::NotFound)? as usize;
        let rule = self.program.rules().get(index).ok_or(Error::NotFound)?;
        match path.resource() {
            Some(4) => Ok(ResourceValue::Str(rule.input_label())),
            Some(5) => Ok(ResourceValue::Str(rule.output_label())),
            _ => Err(Error::NotFound),
        }
    }

    fn resource_instances(&self, path: Path) -> &[u16] {
        match path.resource() {
            Some(4 | 5) => self.program.rule_instances(),
            _ => &[],
        }
    }
}

/// `/3457/0/11` Error Conditions, the registry's bitmap.
///
/// A newtype over the bits rather than a bare `i64`, so a caller reads
/// `conditions.contains(ErrorConditions::OUT_OF_STORAGE)` instead of `value & 64 != 0` —
/// and so the bit numbers appear exactly once, next to the names the DDF gives them.
///
/// Only the two conditions this implementation can actually detect are ever set. The rest
/// are named because the registry names them and a reader needs to know they are
/// deliberately never raised, not forgotten.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ErrorConditions(u32);

impl ErrorConditions {
    /// Nothing wrong.
    pub const NONE: ErrorConditions = ErrorConditions(0);
    /// Bit 0 — no valid program. Raised when the program has no rules: the objects are
    /// present and describe nothing, which a server should be able to tell from a program
    /// that is merely idle.
    pub const NO_VALID_PROGRAM: ErrorConditions = ErrorConditions(1 << 0);
    /// Bit 6 — out of storage memory. Raised when the rules need more than
    /// [`Capacities::max_flash_bytes`] allows, which a server can cause by writing
    /// `/3457/0/9` down.
    pub const OUT_OF_STORAGE: ErrorConditions = ErrorConditions(1 << 6);

    /// Whether every condition in `other` is present.
    pub const fn contains(self, other: ErrorConditions) -> bool {
        self.0 & other.0 == other.0
    }

    /// The union of two condition sets.
    pub const fn union(self, other: ErrorConditions) -> ErrorConditions {
        ErrorConditions(self.0 | other.0)
    }

    /// The bitmap as `/3457/0/11` reports it.
    pub const fn bits(self) -> i64 {
        self.0 as i64
    }
}

/// `/3457/0/13` Supported Capabilities, the registry's bitmap.
///
/// Optional, and implemented because — unlike an electrical measurement — it is a fact
/// about this code rather than about hardware we do not have. Astronomical events are
/// exactly what [`crate::astro`] provides, and rules carry second granularity.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SupportedCapabilities(u32);

impl SupportedCapabilities {
    /// Bit 0 — astronomical events. [`TimeAnchor::Sunrise`] and [`TimeAnchor::Sunset`].
    pub const ASTRONOMICAL_EVENTS: SupportedCapabilities = SupportedCapabilities(1 << 0);
    /// Bit 7 — second granularity for fixed time expressions. [`TimeAnchor::Clock`] is in
    /// seconds after midnight, not minutes.
    pub const SECOND_GRANULARITY: SupportedCapabilities = SupportedCapabilities(1 << 7);

    /// What this implementation supports.
    ///
    /// Deliberately not "everything the registry lists": calendars, sensor inputs, filters
    /// and transactions are all absent, and claiming them here is precisely the kind of
    /// declaration a conformance suite reads and then tests.
    pub const THIS_IMPLEMENTATION: SupportedCapabilities = SupportedCapabilities(
        SupportedCapabilities::ASTRONOMICAL_EVENTS.0 | SupportedCapabilities::SECOND_GRANULARITY.0,
    );

    /// Whether every capability in `other` is present.
    pub const fn contains(self, other: SupportedCapabilities) -> bool {
        self.0 & other.0 == other.0
    }

    /// The bitmap as `/3457/0/13` reports it.
    pub const fn bits(self) -> i64 {
        self.0 as i64
    }

    /// Build an arbitrary capability set, for tests that need to name one we do not have.
    ///
    /// Not public: the whole point of the type is that the only set a caller can obtain is
    /// the one this implementation actually supports.
    #[cfg(test)]
    pub(super) const fn from_bits_for_test(bits: u32) -> SupportedCapabilities {
        SupportedCapabilities(bits)
    }
}

/// Configured capacities of the programming subsystem, as `/3457` reports them.
///
/// Separate from the counts because these are the only part a server may write: how many
/// the device *can* hold is configuration, how many it *does* hold is a fact.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Capacities {
    /// `/3457/0/0` — capacity for `/3452` instances.
    pub max_schedulers: i64,
    /// `/3457/0/2` — capacity for `/3454` instances.
    pub max_functions: i64,
    /// `/3457/0/4` — capacity for `/3453` instances.
    pub max_calendars: i64,
    /// `/3457/0/6` — how many outputs one schedule may drive.
    pub max_actuators: i64,
    /// `/3457/0/9` — flash allocated to program storage, bytes.
    pub max_flash_bytes: i64,
}

impl Default for Capacities {
    /// What this implementation can actually hold: one schedule running one program.
    fn default() -> Self {
        Self {
            max_schedulers: 1,
            max_functions: 1,
            max_calendars: 0,
            max_actuators: 1,
            max_flash_bytes: (MAX_RULES * core::mem::size_of::<TimeRule>()) as i64,
        }
    }
}

/// `/3457` Program Manager (registry object version 1.1).
///
/// Capacity and error reporting for the programming subsystem.
///
/// The "current number of" resources are **counted from the program**, not stored. An
/// earlier version kept them as public fields, which meant `/3457/0/3` could report four
/// program functions while one was running: a resource that reports a number nobody
/// checks is exactly where a conformance suite finds a device lying. Here the only way to
/// change the count is to change the program.
pub struct ProgramManager<'a> {
    program: &'a LightingProgram<'a>,
    capacities: Capacities,
}

impl<'a> ProgramManager<'a> {
    /// Report `capacities` over the subsystem running `program`.
    pub const fn new(program: &'a LightingProgram<'a>, capacities: Capacities) -> Self {
        Self {
            program,
            capacities,
        }
    }

    /// Configured capacities.
    pub const fn capacities(&self) -> Capacities {
        self.capacities
    }

    /// Bytes the running program occupies.
    ///
    /// The rules are the program, and they are a slice of a `Copy` type, so this is exact
    /// rather than an estimate — which is what makes [`ErrorConditions::OUT_OF_STORAGE`]
    /// a fact rather than a guess.
    pub const fn storage_bytes(&self) -> i64 {
        core::mem::size_of_val(self.program.rules) as i64
    }

    /// `/3457/0/11` — conditions currently detected, computed from the live subsystem.
    ///
    /// Derived rather than stored, for the same reason the counts are: a stored error
    /// bitmap is one that can be cleared while the fault is still present.
    pub const fn error_conditions(&self) -> ErrorConditions {
        let mut conditions = ErrorConditions::NONE;
        if self.program.rules.is_empty() {
            conditions = conditions.union(ErrorConditions::NO_VALID_PROGRAM);
        }
        if self.storage_bytes() > self.capacities.max_flash_bytes {
            conditions = conditions.union(ErrorConditions::OUT_OF_STORAGE);
        }
        conditions
    }

    /// `/3457/0/3` — Program Functions present.
    ///
    /// One `/3454` instance exists exactly when there is a program to describe, which is
    /// what makes this a count rather than the constant it looks like: an empty program is
    /// reported as zero functions *and* as [`ErrorConditions::NO_VALID_PROGRAM`], and the
    /// two agree because both read the same slice.
    const fn functions(&self) -> i64 {
        if self.program.rules.is_empty() {
            0
        } else {
            1
        }
    }

    /// `/3457/0/1` — Program Schedulers present.
    const fn schedulers(&self) -> i64 {
        self.functions()
    }

    /// `/3457/0/5` — Calendar instances present. `/3453` is out of scope (§11).
    const fn calendars(&self) -> i64 {
        0
    }
}

const MANAGER_RESOURCES: &[ResourceDef] = &[
    def(0, Access::RW, DataType::Integer), // Max number of Program Schedulers
    def(1, Access::R, DataType::Integer),  // Current number of Program Schedulers
    def(2, Access::RW, DataType::Integer), // Max number of Program Functions
    def(3, Access::R, DataType::Integer),  // Current number of Program Functions
    def(4, Access::RW, DataType::Integer), // Max number of Calendars
    def(5, Access::R, DataType::Integer),  // Current number of Calendar
    def(6, Access::RW, DataType::Integer), // Max number of Actuators
    def(9, Access::RW, DataType::Integer), // Max Flash Memory Allocated
    def(10, Access::R, DataType::Integer), // Flash Memory Free
    def(11, Access::R, DataType::Integer), // Error Conditions
    def(13, Access::R, DataType::Integer), // Supported Capabilities
];

impl Object for ProgramManager<'_> {
    fn id(&self) -> u16 {
        registry::PROGRAM_MANAGER
    }

    fn version(&self) -> ObjectVersion {
        ObjectVersion::new(1, 1)
    }

    fn instances(&self) -> &[u16] {
        &[0]
    }

    fn resources(&self) -> &[ResourceDef] {
        MANAGER_RESOURCES
    }

    fn read(&self, path: Path) -> Result<ResourceValue<'_>, Error> {
        let value = match path.resource() {
            Some(0) => self.capacities.max_schedulers,
            Some(1) => self.schedulers(),
            Some(2) => self.capacities.max_functions,
            Some(3) => self.functions(),
            Some(4) => self.capacities.max_calendars,
            Some(5) => self.calendars(),
            Some(6) => self.capacities.max_actuators,
            Some(9) => self.capacities.max_flash_bytes,
            // Saturating at zero: an over-committed program has no free memory, and a
            // negative "free" figure is not a quantity a server can act on.
            Some(10) => (self.capacities.max_flash_bytes - self.storage_bytes()).max(0),
            Some(11) => self.error_conditions().bits(),
            Some(13) => SupportedCapabilities::THIS_IMPLEMENTATION.bits(),
            _ => return Err(Error::NotFound),
        };
        Ok(ResourceValue::Int(value))
    }

    fn write(&mut self, path: Path, value: ResourceValue<'_>) -> Result<(), Error> {
        let ResourceValue::Int(value) = value else {
            return match path.resource() {
                Some(0 | 2 | 4 | 6 | 9) => Err(Error::TypeMismatch),
                _ => Err(Error::NotAllowed),
            };
        };
        // A capacity below what is already present is not a capacity, it is a promise the
        // next Create would have to break. Because the counts are derived rather than
        // stored, this compares against the live subsystem and cannot be satisfied by
        // rewriting a count first.
        match path.resource() {
            Some(0) if value >= self.schedulers() => self.capacities.max_schedulers = value,
            Some(2) if value >= self.functions() => self.capacities.max_functions = value,
            Some(4) if value >= self.calendars() => self.capacities.max_calendars = value,
            Some(6) if value >= 0 => self.capacities.max_actuators = value,
            Some(9) if value >= 0 => self.capacities.max_flash_bytes = value,
            Some(0 | 2 | 4 | 6 | 9) => return Err(Error::Malformed),
            _ => return Err(Error::NotAllowed),
        }
        Ok(())
    }
}
