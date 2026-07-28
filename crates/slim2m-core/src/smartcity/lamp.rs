//! `/3416` Outdoor Lamp Controller, and the calibration between a command and a duty cycle.

use crate::model::{Access, DataType, Object, ObjectVersion, ResourceDef, ResourceValue};
use crate::{Error, Path};

use super::{def, registry};

/// A lamp brightness command, 0–100 as the uCIFI registry declares.
///
/// A newtype rather than a `u8` because the registry gives `/3416/0/1` the range `0..100`
/// and a `u8` carries 155 values that are not commands. With the range enforced at
/// construction, nothing downstream has to re-check it: [`DimmingCurve::duty`] and
/// [`OutdoorLampController::command`] have no clamp, and cannot silently turn a 200 into
/// a 100. The one place a foreign value enters — a Write off the wire — converts and
/// answers 4.00 when it fails.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct DimmingLevel(u8);

impl DimmingLevel {
    /// Dark. A distinct state, not merely a small number — see [`DimmingCurve::duty`].
    pub const OFF: DimmingLevel = DimmingLevel(0);
    /// Full output.
    pub const FULL: DimmingLevel = DimmingLevel(100);

    /// A command from a percentage, or `None` outside 0–100.
    pub const fn new(percent: u8) -> Option<DimmingLevel> {
        if percent > 100 {
            return None;
        }
        Some(DimmingLevel(percent))
    }

    /// The command as a percentage.
    pub const fn percent(self) -> u8 {
        self.0
    }

    /// Whether this command means the lamp is dark.
    pub const fn is_off(self) -> bool {
        self.0 == 0
    }
}

/// How a 0–100 command becomes a PWM duty cycle.
///
/// Every field is a calibration knob, because every one of them is wrong on real
/// hardware: an LED driver has a dead zone below some duty, a boost converter has a
/// ceiling below full scale, and perceived brightness is nothing like linear in duty. A
/// controller that hardcodes `duty = level * 255 / 100` looks correct and dims visibly
/// only over the top third of its range.
///
/// Fields are private and the constructor is fallible for one reason: a curve with
/// `min_duty > max_duty` is not a dim curve, it is an inverted one, and with public fields
/// nothing stops a caller building it. Under a saturating subtraction it would silently
/// pin the lamp at `min_duty` for every command — a lamp that ignores dimming and reports
/// success.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DimmingCurve {
    min_duty: u16,
    max_duty: u16,
    square_law: bool,
}

impl DimmingCurve {
    /// A linear full-scale 8-bit curve. A starting point for measurement, not a default
    /// to ship: `min_duty` in particular has to be found on the bench.
    pub const EIGHT_BIT_LINEAR: DimmingCurve = DimmingCurve {
        min_duty: 0,
        max_duty: 255,
        square_law: false,
    };

    /// A calibration, or `None` if `min_duty` exceeds `max_duty`.
    ///
    /// `min_duty` is the duty at command 1 — the lowest the lamp still lights at, below
    /// which an LED driver flickers or drops out. `max_duty` is the duty at command 100;
    /// full scale on an 8-bit AVR timer is 255, not 100.
    ///
    /// `square_law` applies `level²/100`, approximating the eye's response to luminance.
    /// Integer arithmetic, so it costs nothing on a target with no FPU. Not a general
    /// gamma: an exponent would want `powf`, and the difference between γ=2 and γ=2.2 is
    /// not visible on a streetlight.
    pub const fn new(min_duty: u16, max_duty: u16, square_law: bool) -> Option<DimmingCurve> {
        if min_duty > max_duty {
            return None;
        }
        Some(DimmingCurve {
            min_duty,
            max_duty,
            square_law,
        })
    }

    /// Duty at command 1.
    pub const fn min_duty(&self) -> u16 {
        self.min_duty
    }

    /// Duty at command 100.
    pub const fn max_duty(&self) -> u16 {
        self.max_duty
    }

    /// Whether the square law is applied.
    pub const fn is_square_law(&self) -> bool {
        self.square_law
    }

    /// Duty cycle for a command.
    ///
    /// Command 0 is off — exactly zero, not `min_duty`. "Off" that still glows is a fault
    /// report waiting to happen, and it is the reason this is not simply a linear
    /// interpolation across the whole range: the curve spans `min_duty..=max_duty` for
    /// commands 1–100 and drops out of it entirely at 0.
    pub const fn duty(&self, level: DimmingLevel) -> u16 {
        if level.is_off() {
            return 0;
        }
        let percent = level.percent() as u32;
        let shaped = if self.square_law {
            percent * percent / 100
        } else {
            percent
        };
        // `new` guarantees max >= min, so this cannot wrap and needs no saturation.
        let span = (self.max_duty - self.min_duty) as u32;
        (self.min_duty as u32 + span * shaped / 100) as u16
    }
}

/// The physical lamp, as far as the data model is concerned.
///
/// One method, taking a duty cycle rather than a percentage: the mapping from "50 %" to a
/// PWM register value is calibration, and calibration belongs to [`DimmingCurve`] where it
/// can be measured and changed, not to a driver that would have to be reflashed.
pub trait LampDriver {
    /// Drive the lamp at `duty`, in the units [`DimmingCurve::max_duty`] is expressed in.
    ///
    /// Returning an error means the lamp did not change; the object then leaves Dimming
    /// level reporting the value the hardware is actually at, not the requested one.
    fn set_duty(&mut self, duty: u16) -> Result<(), Error>;
}

/// `/3416` Outdoor Lamp Controller (registry object version 3.0).
///
/// Mandatory resources only: `/1` Command and `/3` Dimming level. The other 65 are
/// optional and nearly every one would need hardware this rig does not have — see
/// `CONFORMANCE.md` §11 for why an unmeasured current reading is worse than an absent one.
pub struct OutdoorLampController<'a> {
    lamp: &'a mut dyn LampDriver,
    curve: DimmingCurve,
    command: DimmingLevel,
    dimming_level: DimmingLevel,
}

impl<'a> OutdoorLampController<'a> {
    /// A controller driving `lamp` through `curve`, initially off.
    pub fn new(lamp: &'a mut dyn LampDriver, curve: DimmingCurve) -> Self {
        Self {
            lamp,
            curve,
            command: DimmingLevel::OFF,
            dimming_level: DimmingLevel::OFF,
        }
    }

    /// The calibration currently in force.
    pub const fn curve(&self) -> DimmingCurve {
        self.curve
    }

    /// Apply a command, driving the lamp and updating the reported Dimming level.
    ///
    /// This is the path a Write of `/3416/0/1` takes and the path a program takes, so
    /// there is exactly one place where a command becomes light.
    pub fn command(&mut self, level: DimmingLevel) -> Result<(), Error> {
        self.lamp.set_duty(self.curve.duty(level))?;
        self.command = level;
        // No constant-light-output or thermal derating here, so the lamp reaches what it
        // was told. Once optional /30 CLO exists this is where the two diverge, which is
        // why they are two fields rather than one.
        self.dimming_level = level;
        Ok(())
    }

    /// Last accepted `/3416/0/1` Command.
    pub const fn last_command(&self) -> DimmingLevel {
        self.command
    }

    /// Current `/3416/0/3` Dimming level.
    pub const fn dimming_level(&self) -> DimmingLevel {
        self.dimming_level
    }
}

const LAMP_RESOURCES: &[ResourceDef] = &[
    def(1, Access::RW, DataType::Integer), // Command, 0..100
    def(3, Access::R, DataType::Integer),  // Dimming level, 0..100 — reported, not set
];

impl Object for OutdoorLampController<'_> {
    fn id(&self) -> u16 {
        registry::OUTDOOR_LAMP_CONTROLLER
    }

    fn version(&self) -> ObjectVersion {
        ObjectVersion::new(3, 0)
    }

    fn instances(&self) -> &[u16] {
        &[0]
    }

    fn resources(&self) -> &[ResourceDef] {
        LAMP_RESOURCES
    }

    fn read(&self, path: Path) -> Result<ResourceValue<'_>, Error> {
        match path.resource() {
            Some(1) => Ok(ResourceValue::Int(self.command.percent() as i64)),
            Some(3) => Ok(ResourceValue::Int(self.dimming_level.percent() as i64)),
            _ => Err(Error::NotFound),
        }
    }

    fn write(&mut self, path: Path, value: ResourceValue<'_>) -> Result<(), Error> {
        // The single boundary where an untrusted number becomes a DimmingLevel. Out of
        // range is a bad request, not something to clamp into a different brightness: a
        // server that asked for 200 has a bug, and answering 2.04 hides it.
        match (path.resource(), value) {
            (Some(1), ResourceValue::Int(level)) => u8::try_from(level)
                .ok()
                .and_then(DimmingLevel::new)
                .ok_or(Error::Malformed)
                .and_then(|level| self.command(level)),
            (Some(1), _) => Err(Error::TypeMismatch),
            _ => Err(Error::NotAllowed),
        }
    }
}
