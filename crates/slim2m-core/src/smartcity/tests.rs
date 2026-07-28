//! Unit tests for the Smart City objects.
//!
//! In one module rather than beside each type, because the most valuable tests here are
//! the *cross-object* ones — the registry conformance table below checks every object's
//! identity, version and declared resource types in one place, against one transcription
//! of the DDF files. Splitting it per file would mean three partial copies of that table.

use super::*;
use crate::model::{Object, ObjectVersion, ResourceValue};
use crate::{Error, Path};

use crate::astro::Coordinates;

fn p(s: &str) -> Path {
    Path::parse(s).unwrap()
}

/// Milan: 45.46 N, 9.19 E.
fn milan() -> Coordinates {
    Coordinates::new(45.4642, 9.1900).unwrap()
}

/// 2024-06-21 00:00 UTC.
const MIDSUMMER_MIDNIGHT: i64 = 1_718_928_000;

fn level(percent: u8) -> DimmingLevel {
    DimmingLevel::new(percent).expect("test fixture is a legal command")
}

/// A lamp that remembers the last duty it was driven at, standing in for the PWM
/// register the Uno firmware writes.
struct RecordingLamp {
    duty: u16,
    writes: usize,
    fail: bool,
}

impl RecordingLamp {
    const fn working() -> Self {
        Self {
            duty: 0,
            writes: 0,
            fail: false,
        }
    }
}

impl LampDriver for RecordingLamp {
    fn set_duty(&mut self, duty: u16) -> Result<(), Error> {
        if self.fail {
            return Err(Error::ResourceUnavailable);
        }
        self.duty = duty;
        self.writes += 1;
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------
// The registry conformance table
// ---------------------------------------------------------------------------------------

/// One object's identity and declared resource set, transcribed from the registry DDF.
///
/// This is the single fixture the whole GEN1.2-shaped check runs from: for every object we
/// declare, every mandatory uCIFI resource must be present and of the declared type. It is
/// deliberately written out as data rather than derived from the code it checks — a table
/// generated from `resources()` would agree with any bug in `resources()`.
struct RegistryObject {
    id: u16,
    version: ObjectVersion,
    /// `(resource id, type, mandatory in the registry)`.
    resources: &'static [(u16, DataType, bool)],
}

const REGISTRY: &[RegistryObject] = &[
    RegistryObject {
        id: registry::OUTDOOR_LAMP_CONTROLLER,
        version: ObjectVersion::new(3, 0),
        resources: &[(1, DataType::Integer, true), (3, DataType::Integer, true)],
    },
    RegistryObject {
        id: registry::LUMINAIRE_ASSET,
        version: ObjectVersion::V1_0,
        resources: &[
            (1, DataType::String, true),
            (2, DataType::Integer, false),
            (13, DataType::String, false),
        ],
    },
    RegistryObject {
        id: registry::PROGRAM_SCHEDULER,
        version: ObjectVersion::V1_0,
        resources: &[
            (1, DataType::Boolean, true),
            (2, DataType::Integer, true),
            (4, DataType::Integer, true),
            (6, DataType::String, true),
            (7, DataType::String, true),
        ],
    },
    RegistryObject {
        id: registry::PROGRAM_FUNCTION,
        version: ObjectVersion::V1_0,
        resources: &[(4, DataType::String, true), (5, DataType::String, true)],
    },
    RegistryObject {
        id: registry::PROGRAM_MANAGER,
        version: ObjectVersion::new(1, 1),
        resources: &[
            (0, DataType::Integer, true),
            (1, DataType::Integer, true),
            (2, DataType::Integer, true),
            (3, DataType::Integer, true),
            (4, DataType::Integer, true),
            (5, DataType::Integer, true),
            (6, DataType::Integer, true),
            (9, DataType::Integer, true),
            (10, DataType::Integer, false),
            (11, DataType::Integer, true),
            (13, DataType::Integer, false),
        ],
    },
];

/// Build every object once and hand them to `check` as trait objects.
///
/// The objects borrow each other (the program objects borrow the program, the controller
/// borrows the lamp), so they cannot be returned from a function — hence a callback.
fn with_every_object(mut check: impl FnMut(&dyn Object)) {
    let mut bench = RecordingLamp::working();
    let program = LightingProgram::new(RULES, milan()).unwrap();
    let mut lamp = OutdoorLampController::new(&mut bench, CURVE);
    let mut asset = LuminaireAsset::new("07612345678901", 2024, "quay-side-14");
    let mut scheduler = ProgramScheduler::new(0, &["0"], &["1"]).unwrap();
    let mut function = ProgramFunction::new(&program);
    let mut manager = ProgramManager::new(&program, Capacities::default());
    let objects: [&mut dyn Object; 5] = [
        &mut lamp,
        &mut asset,
        &mut scheduler,
        &mut function,
        &mut manager,
    ];
    for object in objects {
        check(object);
    }
}

#[test]
fn every_object_reports_the_id_and_version_the_registry_declares() {
    // A transposed object ID registers fine and then decodes as something else entirely,
    // and a version that claims 1.0 for a 3.0 object makes a server read the wrong
    // resource set. Neither is visible from inside the object.
    let mut seen = 0;
    with_every_object(|object| {
        let expected = REGISTRY
            .iter()
            .find(|entry| entry.id == object.id())
            .unwrap_or_else(|| panic!("object /{} is not in the registry table", object.id()));
        assert_eq!(object.version(), expected.version, "/{}", object.id());
        seen += 1;
    });
    assert_eq!(
        seen,
        REGISTRY.len(),
        "an object was added without a table row"
    );
}

#[test]
fn every_declared_resource_carries_the_type_the_registry_declares() {
    // The GEN1.2 check, run against ourselves: for every object, every mandatory resource
    // present and of the declared type, and no resource declared with a type the registry
    // does not give it.
    with_every_object(|object| {
        let entry = REGISTRY
            .iter()
            .find(|entry| entry.id == object.id())
            .expect("checked by the test above");
        for (id, ty, mandatory) in entry.resources {
            let declared = object.resources().iter().find(|def| def.id == *id);
            match declared {
                Some(def) => assert_eq!(def.ty, *ty, "/{}/0/{id} type", object.id()),
                None => assert!(
                    !mandatory,
                    "/{}/0/{id} is mandatory in the registry and absent",
                    object.id()
                ),
            }
        }
        for def in object.resources() {
            assert!(
                entry.resources.iter().any(|(id, ..)| *id == def.id),
                "/{}/0/{} is declared but is not in the registry table",
                object.id(),
                def.id
            );
        }
    });
}

#[test]
fn every_resource_declared_readable_actually_reads() {
    // A resource in `resources()` that `read` does not answer is a Discover entry the
    // server can see and never fetch — the object promising something it will 4.04.
    with_every_object(|object| {
        for def in object.resources() {
            if !def.access.read || def.multiple {
                continue;
            }
            let path = path_to(object.id(), def.id);
            assert!(
                object.read(path).is_ok(),
                "/{}/0/{} is declared readable but does not read",
                object.id(),
                def.id
            );
        }
    });
}

/// `/object/0/resource` without `format!`, which core tests do not have.
fn path_to(object: u16, resource: u16) -> Path {
    let mut buffer = [0u8; 24];
    let mut len = 0;
    let push = |value: u16, buffer: &mut [u8; 24], len: &mut usize| {
        buffer[*len] = b'/';
        *len += 1;
        let mut digits = [0u8; 5];
        let mut count = 0;
        let mut remaining = value;
        loop {
            digits[count] = b'0' + (remaining % 10) as u8;
            remaining /= 10;
            count += 1;
            if remaining == 0 {
                break;
            }
        }
        while count > 0 {
            count -= 1;
            buffer[*len] = digits[count];
            *len += 1;
        }
    };
    push(object, &mut buffer, &mut len);
    push(0, &mut buffer, &mut len);
    push(resource, &mut buffer, &mut len);
    Path::parse(core::str::from_utf8(&buffer[..len]).unwrap()).unwrap()
}

#[test]
fn the_path_helper_builds_what_it_claims_to() {
    // The helper above is test infrastructure that the assertions depend on, so it gets
    // its own check rather than being trusted.
    assert_eq!(path_to(3416, 3), p("/3416/0/3"));
    assert_eq!(path_to(3457, 11), p("/3457/0/11"));
    assert_eq!(path_to(1, 0), p("/1/0/0"));
}

// ---------------------------------------------------------------------------------------
// /3416 and the dimming curve
// ---------------------------------------------------------------------------------------

#[test]
fn a_command_outside_the_declared_range_cannot_be_constructed() {
    assert_eq!(DimmingLevel::new(101), None);
    assert_eq!(DimmingLevel::new(255), None);
    assert_eq!(DimmingLevel::new(100), Some(DimmingLevel::FULL));
    assert_eq!(DimmingLevel::new(0), Some(DimmingLevel::OFF));
    assert_eq!(DimmingLevel::FULL.percent(), 100);
    assert!(DimmingLevel::OFF.is_off());
    assert!(!level(1).is_off());
}

#[test]
fn an_inverted_curve_cannot_be_constructed() {
    // With public fields and a saturating subtraction this was buildable, and it pinned
    // the lamp at min_duty for every command while reporting success.
    assert_eq!(DimmingCurve::new(200, 100, false), None);
    let flat = DimmingCurve::new(100, 100, false).expect("a single-duty lamp is legal");
    assert_eq!(flat.duty(level(50)), 100);
    assert_eq!(flat.duty(DimmingLevel::FULL), 100);
}

#[test]
fn command_zero_is_off_rather_than_the_lowest_lit_duty() {
    let curve = DimmingCurve::new(40, 255, false).unwrap();
    assert_eq!(curve.duty(DimmingLevel::OFF), 0);
    assert_eq!(curve.duty(level(1)), 42);
    assert_eq!(curve.duty(DimmingLevel::FULL), 255);
}

#[test]
fn the_curve_reports_the_calibration_it_was_built_with() {
    let curve = DimmingCurve::new(40, 200, true).unwrap();
    assert_eq!(curve.min_duty(), 40);
    assert_eq!(curve.max_duty(), 200);
    assert!(curve.is_square_law());
    assert!(!DimmingCurve::EIGHT_BIT_LINEAR.is_square_law());
    assert_eq!(DimmingCurve::EIGHT_BIT_LINEAR.min_duty(), 0);
    assert_eq!(DimmingCurve::EIGHT_BIT_LINEAR.max_duty(), 255);
}

#[test]
fn the_square_law_puts_more_of_the_range_at_the_bottom() {
    let linear = DimmingCurve::EIGHT_BIT_LINEAR;
    let square = DimmingCurve::new(0, 255, true).unwrap();
    assert!(square.duty(level(50)) < linear.duty(level(50)));
    assert_eq!(square.duty(level(50)), 63);
    assert_eq!(linear.duty(level(50)), 127);
    // Both ends are pinned, or the curve would not be a dimming curve.
    assert_eq!(
        square.duty(DimmingLevel::FULL),
        linear.duty(DimmingLevel::FULL)
    );
    assert_eq!(square.duty(DimmingLevel::OFF), 0);
}

#[test]
fn the_curve_is_monotonic_across_its_whole_range() {
    // The property that makes it a dimming curve: brighter command, never dimmer lamp.
    // Checked for both shapes because the square law's integer division is where a
    // rounding change would break it.
    for square_law in [false, true] {
        let curve = DimmingCurve::new(20, 240, square_law).unwrap();
        let mut previous = 0;
        for percent in 1..=100 {
            let duty = curve.duty(level(percent));
            assert!(
                duty >= previous,
                "duty fell from {previous} to {duty} at {percent}% (square_law={square_law})"
            );
            assert!(duty >= curve.min_duty(), "a lit lamp fell below min_duty");
            assert!(duty <= curve.max_duty(), "duty exceeded max_duty");
            previous = duty;
        }
        assert_eq!(previous, 240, "command 100 must reach max_duty exactly");
    }
}

#[test]
fn a_command_write_drives_the_lamp_and_is_reported_by_dimming_level() {
    let mut bench = RecordingLamp::working();
    {
        let mut controller = OutdoorLampController::new(&mut bench, DimmingCurve::EIGHT_BIT_LINEAR);
        controller
            .write(p("/3416/0/1"), ResourceValue::Int(40))
            .unwrap();
        assert_eq!(
            controller.read(p("/3416/0/3")).unwrap(),
            ResourceValue::Int(40)
        );
        assert_eq!(
            controller.read(p("/3416/0/1")).unwrap(),
            ResourceValue::Int(40)
        );
        assert_eq!(controller.last_command(), level(40));
        assert_eq!(controller.dimming_level(), level(40));
        assert_eq!(controller.curve(), DimmingCurve::EIGHT_BIT_LINEAR);
    }
    // The point of the object: a Write reached the hardware, not just a field.
    assert_eq!(bench.duty, 102);
}

#[test]
fn dimming_level_is_not_writable_because_the_registry_says_it_is_read_only() {
    let mut bench = RecordingLamp::working();
    let mut controller = OutdoorLampController::new(&mut bench, DimmingCurve::EIGHT_BIT_LINEAR);
    assert_eq!(
        controller.write(p("/3416/0/3"), ResourceValue::Int(40)),
        Err(Error::NotAllowed)
    );
    assert_eq!(
        controller.write(p("/3416/0/99"), ResourceValue::Int(40)),
        Err(Error::NotAllowed)
    );
}

#[test]
fn a_command_outside_the_declared_range_is_rejected_rather_than_clamped() {
    let mut bench = RecordingLamp::working();
    let mut controller = OutdoorLampController::new(&mut bench, DimmingCurve::EIGHT_BIT_LINEAR);
    for out_of_range in [101, 256, i64::MAX, -1, i64::MIN] {
        assert_eq!(
            controller.write(p("/3416/0/1"), ResourceValue::Int(out_of_range)),
            Err(Error::Malformed),
            "{out_of_range} was not refused"
        );
    }
    assert_eq!(controller.dimming_level(), DimmingLevel::OFF);
}

#[test]
fn a_command_of_the_wrong_type_is_distinguished_from_one_out_of_range() {
    // 4.00 and 4.15 are different answers on the wire, so the errors behind them must be
    // different too.
    let mut bench = RecordingLamp::working();
    let mut controller = OutdoorLampController::new(&mut bench, DimmingCurve::EIGHT_BIT_LINEAR);
    assert_eq!(
        controller.write(p("/3416/0/1"), ResourceValue::Str("50")),
        Err(Error::TypeMismatch)
    );
    assert_eq!(
        controller.write(p("/3416/0/1"), ResourceValue::Bool(true)),
        Err(Error::TypeMismatch)
    );
}

#[test]
fn a_lamp_that_refuses_leaves_dimming_level_reporting_the_truth() {
    let mut bench = RecordingLamp {
        fail: true,
        ..RecordingLamp::working()
    };
    let mut controller = OutdoorLampController::new(&mut bench, DimmingCurve::EIGHT_BIT_LINEAR);
    assert_eq!(
        controller.command(level(80)),
        Err(Error::ResourceUnavailable)
    );
    assert_eq!(controller.dimming_level(), DimmingLevel::OFF);
    assert_eq!(controller.last_command(), DimmingLevel::OFF);
}

#[test]
fn reading_a_resource_the_lamp_does_not_have_is_not_found() {
    let mut bench = RecordingLamp::working();
    let controller = OutdoorLampController::new(&mut bench, DimmingCurve::EIGHT_BIT_LINEAR);
    assert_eq!(controller.read(p("/3416/0/2")), Err(Error::NotFound));
    assert_eq!(controller.read(p("/3416/0")), Err(Error::NotFound));
}

// ---------------------------------------------------------------------------------------
// /3417
// ---------------------------------------------------------------------------------------

#[test]
fn the_asset_object_reads_back_the_inventory_it_was_given() {
    let mut asset = LuminaireAsset::new("07612345678901", 2024, "quay-side-14");
    assert_eq!(
        asset.read(p("/3417/0/1")).unwrap(),
        ResourceValue::Str("07612345678901")
    );
    assert_eq!(
        asset.read(p("/3417/0/2")).unwrap(),
        ResourceValue::Int(2024)
    );
    assert_eq!(
        asset.read(p("/3417/0/13")).unwrap(),
        ResourceValue::Str("quay-side-14")
    );
    assert_eq!(asset.read(p("/3417/0/3")), Err(Error::NotFound));

    asset
        .write(p("/3417/0/2"), ResourceValue::Int(2025))
        .unwrap();
    assert_eq!(
        asset.read(p("/3417/0/2")).unwrap(),
        ResourceValue::Int(2025)
    );
    assert_eq!(
        asset.write(p("/3417/0/2"), ResourceValue::Str("2025")),
        Err(Error::TypeMismatch)
    );
    assert_eq!(
        asset.write(p("/3417/0/1"), ResourceValue::Str("x")),
        Err(Error::NotAllowed)
    );
}

// ---------------------------------------------------------------------------------------
// The program
// ---------------------------------------------------------------------------------------

/// The rig's measured calibration. Deliberately not the identity, so a test that passes
/// proves the curve was applied rather than skipped.
const CURVE: DimmingCurve = match DimmingCurve::new(20, 240, true) {
    Some(curve) => curve,
    None => panic!("the fixture curve is well ordered"),
};

const RULES: &[TimeRule] = &[
    match TimeRule::new(
        TimeAnchor::Sunset { offset_s: -900 },
        match DimmingLevel::new(100) {
            Some(level) => level,
            None => panic!("100 is a legal command"),
        },
    ) {
        Some(rule) => rule,
        None => panic!("a sunset anchor is always a legal time"),
    },
    match TimeRule::new(
        TimeAnchor::Clock {
            after_midnight_s: 23 * 3600,
        },
        match DimmingLevel::new(40) {
            Some(level) => level,
            None => panic!("40 is a legal command"),
        },
    ) {
        Some(rule) => rule,
        None => panic!("23:00 is inside a day"),
    },
    match TimeRule::new(TimeAnchor::Sunrise { offset_s: 900 }, DimmingLevel::OFF) {
        Some(rule) => rule,
        None => panic!("a sunrise anchor is always a legal time"),
    },
];

fn program() -> LightingProgram<'static> {
    LightingProgram::new(RULES, milan()).expect("three rules is under the ceiling")
}

#[test]
fn a_rule_renders_its_own_labels_so_they_cannot_describe_a_different_rule() {
    // The reason Label exists. There is no way to construct a rule whose labels disagree
    // with its anchor and level, because there is no way to supply them.
    assert_eq!(RULES[0].input_label(), "sunset-15m");
    assert_eq!(RULES[0].output_label(), "100");
    assert_eq!(RULES[1].input_label(), "23:00");
    assert_eq!(RULES[1].output_label(), "40");
    assert_eq!(RULES[2].input_label(), "sunrise+15m");
    assert_eq!(RULES[2].output_label(), "0");
    assert_eq!(RULES[0].at(), TimeAnchor::Sunset { offset_s: -900 });
    assert_eq!(RULES[0].level(), level(100));
}

#[test]
fn a_clock_anchor_outside_a_day_is_not_a_rule() {
    assert_eq!(
        TimeRule::new(
            TimeAnchor::Clock {
                after_midnight_s: 86_400
            },
            DimmingLevel::OFF
        ),
        None
    );
    assert!(TimeRule::new(
        TimeAnchor::Clock {
            after_midnight_s: 86_399
        },
        DimmingLevel::OFF
    )
    .is_some());
    // A sun anchor has no such bound: an offset of a whole day is odd but meaningful.
    assert!(TimeRule::new(TimeAnchor::Sunset { offset_s: 86_400 }, DimmingLevel::OFF).is_some());
}

#[test]
fn a_scheduler_with_more_outputs_than_the_instance_table_is_refused() {
    // The same rule as the program's rule ceiling, for the same reason: an array that
    // could only be reported in part is refused rather than truncated at read time.
    let at_capacity = [""; MAX_RULES];
    let over_capacity = [""; MAX_RULES + 1];
    assert!(ProgramScheduler::new(0, &at_capacity, &["1"]).is_ok());
    assert_eq!(
        ProgramScheduler::new(0, &over_capacity, &["1"]).err(),
        Some(ProgramError::TooManyOutputs)
    );
    assert_eq!(
        ProgramScheduler::new(0, &["1"], &over_capacity).err(),
        Some(ProgramError::TooManyOutputs)
    );
}

#[test]
fn a_program_larger_than_the_instance_table_is_refused_rather_than_truncated() {
    // A silent cap here would report the first 32 rules as though they were the program.
    let one = TimeRule::new(TimeAnchor::Sunset { offset_s: 0 }, DimmingLevel::OFF).unwrap();
    let at_capacity = [one; MAX_RULES];
    let over_capacity = [one; MAX_RULES + 1];
    assert!(LightingProgram::new(&at_capacity, milan()).is_ok());
    assert_eq!(
        LightingProgram::new(&over_capacity, milan()).err(),
        Some(ProgramError::TooManyRules)
    );
}

#[test]
fn a_program_reports_the_rules_and_position_it_was_built_with() {
    let program = program();
    assert_eq!(program.rules().len(), 3);
    assert_eq!(program.coordinates(), milan());
}

#[test]
fn a_program_runs_the_lamp_unattended_across_a_simulated_day() {
    let program = program();
    let mut bench = RecordingLamp::working();
    let mut controller = OutdoorLampController::new(&mut bench, CURVE);

    // Midsummer, midnight to midnight, a minute at a time. The clock is hand-driven: no
    // sleeping, and every transition is observed rather than sampled at the moments we
    // expected them.
    let events = crate::astro::sun_events(MIDSUMMER_MIDNIGHT + 12 * 3600, milan()).unwrap();
    let mut transitions = 0;
    let mut previous = None;
    for minute in 0..(24 * 60) {
        let now = MIDSUMMER_MIDNIGHT + minute * 60;
        program.apply(now, &mut controller).unwrap();
        let current = controller.dimming_level();
        if previous != Some(current) {
            transitions += 1;
            previous = Some(current);
        }
        if now > events.sunrise_s + 3600 && now < events.sunset_s - 3600 {
            assert_eq!(
                current,
                DimmingLevel::OFF,
                "lamp was lit at {now}, in daylight"
            );
        }
        if now > events.sunset_s && now < MIDSUMMER_MIDNIGHT + 23 * 3600 {
            assert_eq!(
                current,
                level(100),
                "lamp was not at full output after sunset"
            );
        }
        if now > MIDSUMMER_MIDNIGHT + 23 * 3600 {
            assert_eq!(current, level(40), "lamp did not drop to the night level");
        }
    }
    // Four: the cold-boot catch-up to yesterday's still-in-force 23:00 rule, then
    // sunrise-off, sunset-on and 23:00-dim. The catch-up is the one that matters — a lamp
    // powered on at 00:01 must reach the night level without waiting twenty hours.
    assert_eq!(
        transitions, 4,
        "unexpected number of level changes in a day"
    );
}

#[test]
fn applying_a_program_that_asks_for_no_change_does_not_touch_the_hardware() {
    // `apply` is documented as safe to call from a main loop. If it wrote the PWM register
    // every call, "idempotent" would be a comment rather than a property.
    let program = program();
    let mut bench = RecordingLamp::working();
    {
        let mut controller = OutdoorLampController::new(&mut bench, CURVE);
        for _ in 0..100 {
            program
                .apply(MIDSUMMER_MIDNIGHT + 3600, &mut controller)
                .unwrap();
        }
    }
    assert_eq!(bench.writes, 1, "apply wrote the lamp more than once");
}

#[test]
fn a_rule_fires_at_its_anchor_plus_its_offset_to_the_second() {
    // The day-long simulation asserts the lamp is off "well after sunrise", which a sign
    // error on the offset satisfies just as well — sunrise minus fifteen minutes is still
    // before that. This pins the instant, which is the only thing that distinguishes them.
    let program = program();
    let events = crate::astro::sun_events(MIDSUMMER_MIDNIGHT + 12 * 3600, milan()).unwrap();

    // /3454 rule 2 is sunrise+15m -> off. One second before, the night level is still in
    // force; at the instant itself, the lamp is out.
    let sunrise_rule = events.sunrise_s + 900;
    assert_eq!(program.level_at(sunrise_rule - 1), Some(level(40)));
    assert_eq!(program.level_at(sunrise_rule), Some(DimmingLevel::OFF));

    // Rule 0 is sunset-15m -> full.
    let sunset_rule = events.sunset_s - 900;
    assert_eq!(program.level_at(sunset_rule - 1), Some(DimmingLevel::OFF));
    assert_eq!(program.level_at(sunset_rule), Some(level(100)));

    // And the clock rule, which is the one anchor whose instant does not move with the sun.
    let night_rule = MIDSUMMER_MIDNIGHT + 23 * 3600;
    assert_eq!(program.level_at(night_rule - 1), Some(level(100)));
    assert_eq!(program.level_at(night_rule), Some(level(40)));
}

#[test]
fn before_the_first_rule_of_the_day_yesterdays_last_rule_is_still_in_force() {
    // 02:00 UTC on a June night: after 23:00, so the night-time level.
    assert_eq!(
        program().level_at(MIDSUMMER_MIDNIGHT + 2 * 3600),
        Some(level(40))
    );
}

#[test]
fn a_program_with_no_rules_asks_for_nothing_rather_than_for_darkness() {
    let program = LightingProgram::new(&[], milan()).unwrap();
    assert_eq!(program.level_at(MIDSUMMER_MIDNIGHT), None);

    // And leaves the lamp alone rather than driving it to zero.
    let mut bench = RecordingLamp::working();
    {
        let mut controller = OutdoorLampController::new(&mut bench, CURVE);
        controller.command(level(70)).unwrap();
        program.apply(MIDSUMMER_MIDNIGHT, &mut controller).unwrap();
        assert_eq!(controller.dimming_level(), level(70));
    }
    assert_eq!(bench.writes, 1);
}

#[test]
fn a_polar_night_drops_the_sun_rules_and_keeps_the_clock_rules() {
    // Longyearbyen in midwinter: the sun never rises, so the two sun-anchored rules cannot
    // resolve. The 23:00 clock rule still can, and is the only thing in force.
    let arctic = Coordinates::new(78.22, 15.63).unwrap();
    let program = LightingProgram::new(RULES, arctic).unwrap();
    let midwinter_noon = 1_734_782_400; // 2024-12-21 12:00 UTC
    assert_eq!(program.level_at(midwinter_noon), Some(level(40)));

    // With only sun rules, the same day has nothing to say — rather than a fabricated one.
    let sun_only = &RULES[..1];
    let program = LightingProgram::new(sun_only, arctic).unwrap();
    assert_eq!(program.level_at(midwinter_noon), None);
}

// ---------------------------------------------------------------------------------------
// /3452, /3454, /3457
// ---------------------------------------------------------------------------------------

#[test]
fn the_program_function_exposes_every_rule_it_is_running() {
    let program = program();
    let function = ProgramFunction::new(&program);
    assert_eq!(
        function.resource_instances(p("/3454/0/4")).len(),
        RULES.len()
    );
    assert_eq!(
        function.resource_instances(p("/3454/0/5")).len(),
        RULES.len()
    );
    assert_eq!(function.resource_instances(p("/3454/0/9")).len(), 0);
    assert_eq!(
        function.read(p("/3454/0/4/0")).unwrap(),
        ResourceValue::Str("sunset-15m")
    );
    assert_eq!(
        function.read(p("/3454/0/5/2")).unwrap(),
        ResourceValue::Str("0")
    );
    // Past the end of the program, and a resource the object does not have.
    assert_eq!(function.read(p("/3454/0/4/9")), Err(Error::NotFound));
    assert_eq!(function.read(p("/3454/0/9/0")), Err(Error::NotFound));
    // Without a resource instance there is nothing to answer with: these are arrays.
    assert_eq!(function.read(p("/3454/0/4")), Err(Error::NotFound));
}

#[test]
fn the_scheduler_reads_and_writes_the_scalars_a_server_owns() {
    let mut scheduler = ProgramScheduler::new(7, &["0", "1"], &["1"]).unwrap();
    assert_eq!(
        scheduler.read(p("/3452/0/1")).unwrap(),
        ResourceValue::Bool(true)
    );
    // Through the accessor as well as through the object: they are two code paths, and a
    // schedule that reports itself inactive would silently stop driving the lamp.
    assert!(scheduler.is_active(), "a new schedule starts active");
    assert_eq!(scheduler.priority(), 0);
    assert_eq!(
        scheduler.read(p("/3452/0/2")).unwrap(),
        ResourceValue::Int(0)
    );
    assert_eq!(
        scheduler.read(p("/3452/0/4")).unwrap(),
        ResourceValue::Int(7)
    );
    assert_eq!(
        scheduler.read(p("/3452/0/6/1")).unwrap(),
        ResourceValue::Str("1")
    );
    assert_eq!(
        scheduler.read(p("/3452/0/7/0")).unwrap(),
        ResourceValue::Str("1")
    );
    assert_eq!(scheduler.read(p("/3452/0/6/2")), Err(Error::NotFound));
    assert_eq!(scheduler.read(p("/3452/0/3")), Err(Error::NotFound));

    scheduler
        .write(p("/3452/0/1"), ResourceValue::Bool(false))
        .unwrap();
    scheduler
        .write(p("/3452/0/2"), ResourceValue::Int(5))
        .unwrap();
    assert!(!scheduler.is_active());
    assert_eq!(scheduler.priority(), 5);
    assert_eq!(
        scheduler.read(p("/3452/0/1")).unwrap(),
        ResourceValue::Bool(false)
    );

    assert_eq!(
        scheduler.write(p("/3452/0/1"), ResourceValue::Int(1)),
        Err(Error::TypeMismatch)
    );
    assert_eq!(
        scheduler.write(p("/3452/0/2"), ResourceValue::Bool(true)),
        Err(Error::TypeMismatch)
    );
    // The arrays and the Program Function link are read-only.
    assert_eq!(
        scheduler.write(p("/3452/0/4"), ResourceValue::Int(1)),
        Err(Error::NotAllowed)
    );
    assert_eq!(
        scheduler.write(p("/3452/0/6/0"), ResourceValue::Str("x")),
        Err(Error::NotAllowed)
    );
}

#[test]
fn the_scheduler_reports_instances_only_for_its_two_arrays() {
    let scheduler = ProgramScheduler::new(0, &["0", "1", "2"], &["1"]).unwrap();
    assert_eq!(scheduler.resource_instances(p("/3452/0/6")).len(), 3);
    assert_eq!(scheduler.resource_instances(p("/3452/0/7")).len(), 1);
    assert_eq!(scheduler.resource_instances(p("/3452/0/1")).len(), 0);
    assert_eq!(scheduler.resource_instances(p("/3452/0/2")).len(), 0);
}

#[test]
fn the_manager_counts_the_subsystem_rather_than_reporting_a_stored_number() {
    // The counts are derived, so there is no write that makes /3457/0/3 disagree with the
    // number of programs actually running.
    let program = program();
    let manager = ProgramManager::new(&program, Capacities::default());
    assert_eq!(manager.read(p("/3457/0/1")).unwrap(), ResourceValue::Int(1));
    assert_eq!(manager.read(p("/3457/0/3")).unwrap(), ResourceValue::Int(1));
    assert_eq!(manager.read(p("/3457/0/5")).unwrap(), ResourceValue::Int(0));
    assert_eq!(
        manager.read(p("/3457/0/11")).unwrap(),
        ResourceValue::Int(0)
    );
    assert_eq!(manager.read(p("/3457/0/7")), Err(Error::NotFound));
}

#[test]
fn every_writable_capacity_is_writable_and_every_count_is_not() {
    let program = program();
    let mut manager = ProgramManager::new(&program, Capacities::default());
    for (path, resource) in [
        ("/3457/0/0", 0),
        ("/3457/0/2", 2),
        ("/3457/0/4", 4),
        ("/3457/0/6", 6),
        ("/3457/0/9", 9),
    ] {
        manager.write(p(path), ResourceValue::Int(9)).unwrap();
        assert_eq!(
            manager.read(p(path)).unwrap(),
            ResourceValue::Int(9),
            "capacity {resource} did not take"
        );
        assert_eq!(
            manager.write(p(path), ResourceValue::Bool(true)),
            Err(Error::TypeMismatch),
            "capacity {resource} accepted a non-Integer"
        );
    }
    assert_eq!(manager.capacities().max_schedulers, 9);
    assert_eq!(manager.capacities().max_flash_bytes, 9);

    for path in ["/3457/0/1", "/3457/0/3", "/3457/0/5", "/3457/0/11"] {
        assert_eq!(
            manager.write(p(path), ResourceValue::Int(4)),
            Err(Error::NotAllowed),
            "{path} is a count and must not be writable"
        );
        assert_eq!(
            manager.write(p(path), ResourceValue::Bool(true)),
            Err(Error::NotAllowed)
        );
    }
}

#[test]
fn a_capacity_below_what_is_already_present_is_refused() {
    let program = program();
    let mut manager = ProgramManager::new(&program, Capacities::default());
    // One scheduler and one function are running, so zero is not a capacity.
    assert_eq!(
        manager.write(p("/3457/0/0"), ResourceValue::Int(0)),
        Err(Error::Malformed)
    );
    assert_eq!(
        manager.write(p("/3457/0/2"), ResourceValue::Int(0)),
        Err(Error::Malformed)
    );
    // Exactly the present count is legal: it means "full", not "impossible".
    manager
        .write(p("/3457/0/0"), ResourceValue::Int(1))
        .unwrap();
    // No calendars are running, so zero is a legal calendar capacity.
    manager
        .write(p("/3457/0/4"), ResourceValue::Int(0))
        .unwrap();
    // Negative is never a capacity, for any of them.
    for path in [
        "/3457/0/0",
        "/3457/0/2",
        "/3457/0/4",
        "/3457/0/6",
        "/3457/0/9",
    ] {
        assert_eq!(
            manager.write(p(path), ResourceValue::Int(-1)),
            Err(Error::Malformed),
            "{path} accepted a negative capacity"
        );
    }
}

#[test]
fn an_empty_program_is_reported_as_an_error_condition_not_as_a_healthy_zero() {
    // A device with the programming objects present and nothing to run is a real state,
    // and the registry has a bit for it. Reporting zero functions and no error would say
    // "working, idle" — which is what an operator would act on.
    let empty = LightingProgram::new(&[], milan()).unwrap();
    let manager = ProgramManager::new(&empty, Capacities::default());
    assert!(manager
        .error_conditions()
        .contains(ErrorConditions::NO_VALID_PROGRAM));
    assert_eq!(manager.read(p("/3457/0/3")).unwrap(), ResourceValue::Int(0));
    assert_eq!(manager.read(p("/3457/0/1")).unwrap(), ResourceValue::Int(0));
    assert_eq!(
        manager.read(p("/3457/0/11")).unwrap(),
        ResourceValue::Int(ErrorConditions::NO_VALID_PROGRAM.bits())
    );

    // A running program is healthy and says so.
    let running = program();
    let manager = ProgramManager::new(&running, Capacities::default());
    assert_eq!(manager.error_conditions(), ErrorConditions::NONE);
    assert_eq!(
        manager.read(p("/3457/0/11")).unwrap(),
        ResourceValue::Int(0)
    );
}

#[test]
fn shrinking_the_flash_allowance_below_the_program_raises_out_of_storage() {
    // The error bitmap is derived, so a server can cause this condition and then observe
    // it — and cannot clear it by writing the bitmap, because the bitmap is not writable.
    let program = program();
    let mut manager = ProgramManager::new(&program, Capacities::default());
    assert_eq!(manager.error_conditions(), ErrorConditions::NONE);
    assert!(manager.storage_bytes() > 0);

    manager
        .write(p("/3457/0/9"), ResourceValue::Int(1))
        .unwrap();
    assert!(manager
        .error_conditions()
        .contains(ErrorConditions::OUT_OF_STORAGE));
    assert!(!manager
        .error_conditions()
        .contains(ErrorConditions::NO_VALID_PROGRAM));
    // Free memory saturates at zero rather than going negative.
    assert_eq!(
        manager.read(p("/3457/0/10")).unwrap(),
        ResourceValue::Int(0)
    );

    // Restoring the allowance clears it, because nothing stored it.
    manager
        .write(p("/3457/0/9"), ResourceValue::Int(manager.storage_bytes()))
        .unwrap();
    assert_eq!(manager.error_conditions(), ErrorConditions::NONE);
    assert_eq!(
        manager.read(p("/3457/0/10")).unwrap(),
        ResourceValue::Int(0)
    );
}

#[test]
fn free_flash_is_the_allowance_less_what_the_program_occupies() {
    let program = program();
    let mut manager = ProgramManager::new(&program, Capacities::default());
    manager
        .write(
            p("/3457/0/9"),
            ResourceValue::Int(manager.storage_bytes() + 128),
        )
        .unwrap();
    assert_eq!(
        manager.read(p("/3457/0/10")).unwrap(),
        ResourceValue::Int(128)
    );
}

#[test]
fn error_and_capability_bitmaps_use_the_bit_positions_the_registry_defines() {
    // The DDF numbers the bits; getting one wrong reports a different fault entirely.
    assert_eq!(ErrorConditions::NONE.bits(), 0);
    assert_eq!(ErrorConditions::NO_VALID_PROGRAM.bits(), 1);
    assert_eq!(ErrorConditions::OUT_OF_STORAGE.bits(), 64);
    assert_eq!(SupportedCapabilities::ASTRONOMICAL_EVENTS.bits(), 1);
    assert_eq!(SupportedCapabilities::SECOND_GRANULARITY.bits(), 128);

    let both = ErrorConditions::NO_VALID_PROGRAM.union(ErrorConditions::OUT_OF_STORAGE);
    assert_eq!(both.bits(), 65);
    // Union must be idempotent on overlapping sets. Exclusive-or would pass every
    // assertion built from disjoint bits and then silently *clear* a condition the second
    // time it was raised — which is exactly how a fault reports itself as healthy.
    assert_eq!(both.union(both), both);
    assert_eq!(
        both.union(ErrorConditions::OUT_OF_STORAGE),
        both,
        "raising a condition that is already set must not clear it"
    );
    assert_eq!(
        ErrorConditions::NO_VALID_PROGRAM.union(ErrorConditions::NO_VALID_PROGRAM),
        ErrorConditions::NO_VALID_PROGRAM
    );
    assert!(both.contains(ErrorConditions::NO_VALID_PROGRAM));
    assert!(both.contains(ErrorConditions::OUT_OF_STORAGE));
    assert!(!ErrorConditions::NO_VALID_PROGRAM.contains(ErrorConditions::OUT_OF_STORAGE));
    assert!(ErrorConditions::NONE.contains(ErrorConditions::NONE));
}

#[test]
fn we_declare_only_the_capabilities_we_actually_have() {
    // A capability bitmap is a claim a conformance suite reads and then tests. Astronomical
    // events and second granularity are real here; calendars and sensor inputs are not.
    let declared = SupportedCapabilities::THIS_IMPLEMENTATION;
    assert!(declared.contains(SupportedCapabilities::ASTRONOMICAL_EVENTS));
    assert!(declared.contains(SupportedCapabilities::SECOND_GRANULARITY));
    // Bit 5 is Calendar, which /3453 would provide and which is OUT of scope. Asserted
    // through `contains` as well as through the raw bits, because a `contains` that
    // answered true for everything would make every capability claim above vacuous.
    assert_eq!(
        declared.bits() & (1 << 5),
        0,
        "we do not implement calendars"
    );
    let calendar = SupportedCapabilities::from_bits_for_test(1 << 5);
    assert!(
        !declared.contains(calendar),
        "we do not implement calendars"
    );
    assert!(!SupportedCapabilities::ASTRONOMICAL_EVENTS
        .contains(SupportedCapabilities::SECOND_GRANULARITY));
    let program = program();
    let manager = ProgramManager::new(&program, Capacities::default());
    assert_eq!(
        manager.read(p("/3457/0/13")).unwrap(),
        ResourceValue::Int(declared.bits())
    );
}

#[test]
fn the_default_capacities_describe_what_this_implementation_can_hold() {
    // A capacity that overstates the device is the same defect as a count that lies.
    let capacities = Capacities::default();
    assert_eq!(capacities.max_schedulers, 1);
    assert_eq!(capacities.max_functions, 1);
    assert_eq!(capacities.max_calendars, 0);
    assert_eq!(capacities.max_actuators, 1);
    assert!(capacities.max_flash_bytes > 0);
}
