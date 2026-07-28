//! Tier-1 test of the uCIFI Smart City data model against a real Eclipse Leshan server.
//!
//! Separate from `leshan.rs` because that file is ETS Configuration C.1 and must stay
//! exactly that — adding `/3416` to its object list would change what `int-101` asserts.
//! The cost is a second JVM for the tier, which is the cheaper of the two mistakes.
//!
//! What this proves that the core's own tests cannot: Leshan *decodes* these objects. It
//! knows nothing about 3416 or 3417, so it reads them through the same generic SenML CBOR
//! path a conformance suite would, and a resource whose declared type disagreed with its
//! encoding would surface here rather than in a report someone else writes.
//!
//! The lamp behind `/3416` is an in-process [`LampDriver`] rather than the Uno: this test
//! runs in CI, where there is no serial port. `SerialLamp`'s own tests cover the link, and
//! `task-076` covers the two joined together on a bench.

#![cfg(feature = "nosec")]

mod harness;

use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use harness::{Leshan, Value};
use slim2m_core::astro::Coordinates;
use slim2m_core::endpoint::Endpoint;
use slim2m_core::machine::{Client, Input, Policy, State};
use slim2m_core::objects::{Device, Security, Server};
use slim2m_core::smartcity::{
    Capacities, DimmingCurve, DimmingLevel, LampDriver, LightingProgram, LuminaireAsset,
    OutdoorLampController, ProgramFunction, ProgramManager, ProgramScheduler, TimeAnchor, TimeRule,
};
use slim2m_core::{Error, Object, ServerId};
use slim2m_hosted::{Runtime, SystemClock, UdpTransport, UrandomRng};

const ENDPOINT: &str = "urn:slim2m:leshan-streetlight";

/// The rig's measured calibration. Deliberately not full-scale-linear: a curve that is
/// the identity proves nothing about whether the curve is applied at all.
const CURVE: DimmingCurve = match DimmingCurve::new(20, 240, true) {
    Some(curve) => curve,
    None => panic!("the rig calibration is well ordered"),
};

/// A command that is known at compile time, so the rule table lives in flash.
const fn level(percent: u8) -> DimmingLevel {
    match DimmingLevel::new(percent) {
        Some(level) => level,
        None => panic!("the fixture commands are inside 0..=100"),
    }
}

const fn rule(at: TimeAnchor, level: DimmingLevel) -> TimeRule {
    match TimeRule::new(at, level) {
        Some(rule) => rule,
        None => panic!("the fixture anchors are legal times of day"),
    }
}

const RULES: &[TimeRule] = &[
    rule(TimeAnchor::Sunset { offset_s: -900 }, level(100)),
    rule(
        TimeAnchor::Clock {
            after_midnight_s: 23 * 3600,
        },
        level(40),
    ),
    rule(TimeAnchor::Sunrise { offset_s: 900 }, DimmingLevel::OFF),
];

/// A lamp that only remembers its duty. The bench rig's LED is `task-076`.
struct BenchLamp;

impl LampDriver for BenchLamp {
    fn set_duty(&mut self, _duty: u16) -> Result<(), Error> {
        Ok(())
    }
}

#[test]
fn leshan_reads_and_drives_the_ucifi_streetlight_data_model() {
    if harness::skipped() {
        eprintln!("SLIM2M_SKIP_LESHAN=1: explicitly skipping the real-server tier");
        return;
    }

    // Leshan decodes an object it has no model for as all-Strings, which would make a type
    // assertion pass against a client that encoded everything as text. `-m` hands it the
    // registry definitions, so its decoder becomes the oracle for the declared type — the
    // same move a conformance suite makes.
    let models = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/ucifi-models");
    let leshan = Leshan::named("smartcity").models(models).start();
    let coap = leshan.coap().to_string();
    let (stop_tx, stop_rx) = mpsc::channel();
    let (registered_tx, registered_rx) = mpsc::channel();

    let client = thread::spawn(move || {
        let server_id = ServerId::new(1).unwrap();
        let uri = format!("coap://{coap}");
        let mut security = Security::nosec(&uri, 1);
        let mut server = Server::new(1, 300);
        let mut device = Device::new("slim2m", "streetlight", "sl-0001");
        let mut bench = BenchLamp;
        let mut lamp = OutdoorLampController::new(&mut bench, CURVE);
        let mut asset = LuminaireAsset::new("07612345678901", 2024, "quay-side-14");
        // Milan, roughly. A real position, because the astro program computes against it.
        let milan = Coordinates::new(45.4642, 9.1900).expect("Milan is on the Earth");
        let program = LightingProgram::new(RULES, milan).expect("three rules fit");
        let mut function = ProgramFunction::new(&program);
        let mut scheduler =
            ProgramScheduler::new(0, &["0"], &["1"]).expect("one output is under the ceiling");
        let mut manager = ProgramManager::new(&program, Capacities::default());
        let mut objects: [&mut dyn Object; 8] = [
            &mut security,
            &mut server,
            &mut device,
            &mut lamp,
            &mut asset,
            &mut scheduler,
            &mut function,
            &mut manager,
        ];
        let lwm2m: Client<'_, '_, 1, 8> = Client::new(&mut objects, Policy::default());
        let mut endpoint: Endpoint<'_, '_, 1, 8> = Endpoint::new(lwm2m, ENDPOINT);
        endpoint.add_server(server_id).unwrap();
        let transport = UdpTransport::connect(&coap, Duration::from_millis(100)).unwrap();
        let mut runtime: Runtime<'_, '_, _, _, _, 1024> = Runtime::new(
            endpoint,
            transport,
            UrandomRng::new().unwrap(),
            SystemClock::new(),
            server_id,
        );

        runtime.drive(Input::Start).unwrap();
        loop {
            runtime.step().unwrap();
            if runtime.state() == Some(State::Registered) {
                registered_tx.send(()).unwrap();
                break;
            }
        }
        while stop_rx.try_recv().is_err() {
            runtime.step().unwrap();
        }
        runtime.drive(Input::Stop).unwrap();
        for _ in 0..20 {
            runtime.step().unwrap();
        }
    });

    registered_rx
        .recv_timeout(Duration::from_secs(15))
        .expect("client did not register with Leshan");

    const CASE: &str = "ucifi";

    // The uCIFI objects must be in the object list, with their registry versions attached:
    // 3416 is at 3.0 and 3457 at 1.1, and a server that assumed the implicit 1.0 would
    // decode the wrong resource set. Only a real server parsing our Register proves it.
    let clients = leshan.registrations();
    for object in ["3416", "3417", "3452", "3454", "3457"] {
        if !clients.contains(&format!("\"{object}\":[0]")) {
            leshan.fail(
                CASE,
                "the Register object list",
                &format!("/{object} to be registered"),
                &clients,
            );
        }
    }
    for (object, version) in [("3416", "3.0"), ("3457", "1.1")] {
        let expected =
            format!("{{\"url\":\"/{object}\",\"attributes\":{{\"ver\":\"{version}\"}}}}");
        if !clients.contains(&expected) {
            leshan.fail(
                CASE,
                "the Register object list",
                &format!("/{object} advertised at version {version}"),
                &clients,
            );
        }
    }

    // task-073 AC#1: a Read of /3416/0/3 returns the current dimming level, and the lamp
    // starts dark.
    expect_integer(&leshan, "/3416/0/3", 0);

    // task-073 AC#3 and AC#2: Command switches the lamp on, dims it, and switches it off,
    // with Dimming level following each time. Zero is a distinct state, not a small number.
    for command in [100, 40, 0] {
        leshan.write(CASE, ENDPOINT, "/3416/0/1", Value::Integer(command));
        expect_integer(&leshan, "/3416/0/3", command);
    }

    // The registry declares Dimming level read-only.
    leshan.write_refused(
        CASE,
        ENDPOINT,
        "/3416/0/3",
        Value::Integer(80),
        "METHOD_NOT_ALLOWED(405)",
    );
    // And the declared range is enforced rather than clamped.
    leshan.write_refused(
        CASE,
        ENDPOINT,
        "/3416/0/1",
        Value::Integer(101),
        "BAD_REQUEST(400)",
    );

    // task-100 AC#1 and AC#2: Leshan reads the inventory back, with the declared types.
    expect_string(&leshan, "/3417/0/1", "07612345678901");
    expect_integer(&leshan, "/3417/0/2", 2024);

    // task-108 AC#1: the program objects expose their mandatory resources, decoded by a
    // server that has never heard of them.
    let state = leshan.read(CASE, ENDPOINT, "/3452/0/1");
    if state.ty.as_deref() != Some("BOOLEAN") || state.value.as_deref() != Some("true") {
        leshan.fail(CASE, "Read /3452/0/1", "the Boolean true", &state.raw);
    }
    let rules = leshan.read(CASE, ENDPOINT, "/3454/0/4");
    for label in ["sunset-15m", "23:00", "sunrise+15m"] {
        if !rules.contains(label) {
            leshan.fail(
                CASE,
                "Read /3454/0/4",
                &format!("the Time Input Array to carry {label}"),
                &rules.raw,
            );
        }
    }

    // Error Conditions is derived from the running program, so a healthy device reports
    // zero here and could not report zero if the program were empty.
    expect_integer(&leshan, "/3457/0/11", 0);
    // Bit 0 astronomical events + bit 7 second granularity.
    expect_integer(&leshan, "/3457/0/13", 129);

    // An object-level Read of /3416 goes through SenML CBOR, which is where a resource
    // whose declared type disagreed with its encoding would actually break.
    let object = leshan.read(CASE, ENDPOINT, "/3416");
    if !(object.contains("\"kind\":\"obj\"") && object.contains("\"id\":3")) {
        leshan.fail(
            CASE,
            "Read /3416",
            "the object with its instance and resources",
            &object.raw,
        );
    }

    stop_tx.send(()).unwrap();
    client.join().expect("client thread panicked");
}

/// Read a resource and assert it decoded as the expected Integer.
///
/// The type half is the point: without the registry models loaded, Leshan would report
/// every one of these as a String and the assertion would still find the digits.
fn expect_integer(leshan: &Leshan, path: &str, expected: i64) {
    let reading = leshan.read("ucifi", ENDPOINT, path);
    if reading.ty.as_deref() != Some("INTEGER")
        || reading.value.as_deref() != Some(&expected.to_string())
    {
        leshan.fail(
            "ucifi",
            &format!("Read {path}"),
            &format!("the Integer {expected}"),
            &reading.raw,
        );
    }
}

/// Read a resource and assert it decoded as the expected String.
fn expect_string(leshan: &Leshan, path: &str, expected: &str) {
    let reading = leshan.read("ucifi", ENDPOINT, path);
    if reading.ty.as_deref() != Some("STRING") || reading.value.as_deref() != Some(expected) {
        leshan.fail(
            "ucifi",
            &format!("Read {path}"),
            &format!("the String {expected:?}"),
            &reading.raw,
        );
    }
}
