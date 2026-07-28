//! Tier-1 integration test against a real Eclipse Leshan server.
//!
//! The fixture is **ETS Configuration C.1** (`OMA-ETS-LightweightM2M_INT-V1_2_1` Annex C):
//! `/0/0`, `/1/0` with resources 0, 1, 6, 7 and executable 8, and `/3/0` with resources
//! 0, 1, 2, 3, 11/0, 16 and executable 4. Annex C states a richer configuration MAY be
//! used as long as it contains the minimum features, which is what lets `/3/0/17` stay.
//! The one deviation is deliberate: C.1 says PSK mode, and this file is the NoSec tier —
//! PSK against Leshan is `leshan_dtls.rs`. `CONFORMANCE.md` §10 records that split.
//!
//! Each phase below is named for the `int-` test case it performs, so coverage can be read
//! against a document OMA publishes rather than against our own vocabulary. The mapping
//! table is in `CONFORMANCE.md` §10; cases we do not perform are absent from it rather
//! than listed.
//!
//! This file deliberately contains one `#[test]`. Rust runs each integration-test file as
//! one process, so one test means one JVM for the whole tier rather than one JVM per
//! assertion — and the `int-` cases are ordered, not independent: int-102 changes the
//! lifetime int-104 relies on, and int-103 ends the registration.
//! `AGENTS.md` defines Leshan's REST representation as the oracle: the checks below do not
//! infer success from slim2m's own state.

#![cfg(feature = "nosec")]

mod harness;

use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use harness::{Leshan, Value};
use slim2m_core::endpoint::Endpoint;
use slim2m_core::machine::{Client, Input, Policy, State};
use slim2m_core::objects::{Device, Security, Server};
use slim2m_core::register::Version;
use slim2m_core::{Object, ServerId};
use slim2m_hosted::{Runtime, SystemClock, UdpTransport, UrandomRng};

const ENDPOINT: &str = "urn:slim2m:leshan-harness";

/// C.1 `/1/0/1` Lifetime. int-102 rewrites it to 20 s from the server side.
const C1_LIFETIME_S: u32 = 86_400;
/// The lifetime int-102 sets, and which int-104 then triggers an Update against.
const INT_102_LIFETIME_S: u32 = 20;

#[test]
fn the_ets_c1_fixture_passes_the_int_cases_recorded_in_conformance_section_10() {
    if harness::skipped() {
        eprintln!("SLIM2M_SKIP_LESHAN=1: explicitly skipping the real-server tier");
        return;
    }

    let leshan = Leshan::named("leshan").start();
    let coap = leshan.coap().to_string();
    let (stop_tx, stop_rx) = mpsc::channel();
    let (registered_tx, registered_rx) = mpsc::channel();

    let client = thread::spawn(move || {
        let server_id = ServerId::new(1).unwrap();
        let uri = format!("coap://{coap}");
        // ETS Annex C.1, minus the PSK security mode this tier cannot carry.
        let mut security = Security::nosec(&uri, 1);
        let mut server = Server::new(1, C1_LIFETIME_S);
        let mut device = Device::new("slim2m", "reference", "0001");
        let mut objects: [&mut dyn Object; 3] = [&mut security, &mut server, &mut device];
        let policy = Policy {
            lifetime_s: C1_LIFETIME_S,
            ..Policy::default()
        };
        let lwm2m: Client<'_, '_, 1, 8> = Client::new(&mut objects, policy);
        let mut endpoint: Endpoint<'_, '_, 1, 8> = Endpoint::new(lwm2m, ENDPOINT);
        // int-101 pass-criterion 1: "LwM2M version (MUST be lwm2m=1.1)". Registering at
        // 1.2 and falling back on Leshan's 4.12 would satisfy the *client*, not the test
        // case — the case asserts what the server receives in the first Register.
        endpoint.set_version(Version::V1_1);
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
            if runtime.state() == Some(State::Stopped) {
                return;
            }
        }
        panic!("Leshan did not acknowledge De-register");
    });

    registered_rx
        .recv_timeout(Duration::from_secs(15))
        .expect("client did not register with Leshan");

    int_101_initial_registration(&leshan);
    int_201_querying_basic_information_in_plain_text(&leshan);
    int_222_read_on_object(&leshan);
    int_223_read_on_object_instance(&leshan);
    int_224_read_on_resource(&leshan);
    int_260_discover_command(&leshan);
    int_301_observation_of_parameter_values(&leshan);
    int_241_executable_resource_rebooting_the_device(&leshan);
    every_response_code_reachable_through_leshan(&leshan);
    int_102_registration_update(&leshan);
    int_104_registration_update_trigger(&leshan);
    int_103_deregistration(&leshan, stop_tx, client);
}

/// `LightweightM2M-1.1-int-101` — Initial Registration.
///
/// Pass-criteria 1 and 2: the server receives Endpoint Client Name, lifetime, `lwm2m=1.1`
/// and the object list, with Security `/0` absent from that list, and the client is
/// registered (2.01 Created — Leshan listing the client is that acknowledgement).
fn int_101_initial_registration(leshan: &Leshan) {
    let clients = leshan.registrations();
    for (expectation, needle) in [
        (
            "the endpoint name to round-trip unmangled",
            format!("\"endpoint\":\"{ENDPOINT}\""),
        ),
        (
            "the first Register to carry lwm2m=1.1",
            "\"lwM2mVersion\":\"1.1\"".to_string(),
        ),
        (
            "the requested lifetime",
            format!("\"lifetime\":{C1_LIFETIME_S}"),
        ),
        // Core §6.2.1 and the int-101 pass criterion: Security /0 is never in the list.
        (
            "an object list of exactly /1/0 and /3/0, without /0",
            "\"availableInstances\":{\"1\":[0],\"3\":[0]}".to_string(),
        ),
    ] {
        if !clients.contains(&needle) {
            leshan.fail("int-101", "the initial Register", expectation, &clients);
        }
    }
}

/// `LightweightM2M-1.1-int-201` — Querying basic information in Plain Text format.
///
/// Manufacturer (`/3/0/0`), Model number (`/3/0/1`) and Serial number (`/3/0/2`), each
/// 2.05 Content and each decoded by Leshan as a String.
fn int_201_querying_basic_information_in_plain_text(leshan: &Leshan) {
    for (path, expected) in [
        ("/3/0/0", "slim2m"),
        ("/3/0/1", "reference"),
        ("/3/0/2", "0001"),
    ] {
        let reading = leshan.read("int-201", ENDPOINT, path);
        if reading.ty.as_deref() != Some("STRING") || reading.value.as_deref() != Some(expected) {
            leshan.fail(
                "int-201",
                &format!("Read {path}"),
                &format!("the String {expected:?}"),
                &reading.raw,
            );
        }
    }
}

/// `LightweightM2M-1.1-int-222` — Read on Object.
///
/// A Read of `/1` and of `/3` each answers 2.05 with the Object Instance and all of its
/// resources. Object-depth Reads are SenML CBOR, so this also proves the encoder against
/// a decoder we did not write.
fn int_222_read_on_object(leshan: &Leshan) {
    let server = leshan.read("int-222", ENDPOINT, "/1");
    if !(server.contains("\"kind\":\"obj\"") && server.contains(&C1_LIFETIME_S.to_string())) {
        leshan.fail(
            "int-222",
            "Read /1",
            "the object, its instance and its resources",
            &server.raw,
        );
    }
    let device = leshan.read("int-222", ENDPOINT, "/3");
    if !(device.contains("\"kind\":\"obj\"") && device.contains("\"value\":\"slim2m\"")) {
        leshan.fail(
            "int-222",
            "Read /3",
            "the object, its instance and its resources",
            &device.raw,
        );
    }
}

/// `LightweightM2M-1.1-int-223` — Read on Object Instance.
fn int_223_read_on_object_instance(leshan: &Leshan) {
    let server = leshan.read("int-223", ENDPOINT, "/1/0");
    if !(server.contains("\"kind\":\"instance\"") && server.contains("\"id\":7")) {
        leshan.fail(
            "int-223",
            "Read /1/0",
            "the instance and all its resources, including Binding",
            &server.raw,
        );
    }
    let device = leshan.read("int-223", ENDPOINT, "/3/0");
    if !(device.contains("\"kind\":\"instance\"") && device.contains("\"value\":\"slim2m\"")) {
        leshan.fail(
            "int-223",
            "Read /3/0",
            "the instance and all its resources",
            &device.raw,
        );
    }
}

/// `LightweightM2M-1.1-int-224` — Read on Resource.
fn int_224_read_on_resource(leshan: &Leshan) {
    let lifetime = leshan.read("int-224", ENDPOINT, "/1/0/1");
    if lifetime.ty.as_deref() != Some("INTEGER")
        || lifetime.value.as_deref() != Some(&C1_LIFETIME_S.to_string())
    {
        leshan.fail(
            "int-224",
            "Read /1/0/1",
            &format!("the Integer {C1_LIFETIME_S}"),
            &lifetime.raw,
        );
    }
    let binding = leshan.read("int-224", ENDPOINT, "/3/0/16");
    if binding.ty.as_deref() != Some("STRING") || binding.value.as_deref() != Some("U") {
        leshan.fail("int-224", "Read /3/0/16", "the String \"U\"", &binding.raw);
    }
}

/// `LightweightM2M-1.1-int-260` — Discover Command.
///
/// Discover on `/3` answers 2.05 with the CoRE Link description of the object and its
/// resources, which is a different encoder from every Read above.
fn int_260_discover_command(leshan: &Leshan) {
    let body = leshan.discover("int-260", ENDPOINT, "/3");
    for link in ["/3", "/3/0", "/3/0/0", "/3/0/4", "/3/0/11", "/3/0/16"] {
        if !body.contains(&format!("\"url\":\"{link}\"")) {
            leshan.fail(
                "int-260",
                "Discover /3",
                &format!("a link for {link}"),
                &body,
            );
        }
    }
    // /3/0/11 Error Code is the only multiple resource in C.1, so `dim` is the one
    // attribute this Discover can prove we attach (Core §5.4.2).
    if !body.contains("\"dim\":\"1\"") {
        leshan.fail(
            "int-260",
            "Discover /3",
            "dim on the multiple resource /3/0/11",
            &body,
        );
    }
}

/// `LightweightM2M-1.1-int-301` — Observation and Notification of parameter values.
///
/// Establishing the observation answers 2.05 with the current value; the notification half
/// needs a value that changes, which C.1 deliberately has none of. Recorded as the one
/// genuine gap in the §10 triage.
fn int_301_observation_of_parameter_values(leshan: &Leshan) {
    leshan.observe("int-301", ENDPOINT, "/3/0/0");
}

/// `LightweightM2M-1.1-int-241` — Executable Resource: Rebooting the device.
///
/// C.1 requires `/3/0/4` to be executable. The fixture records the request rather than
/// rebooting the test process, which is the same split the object documents: the data
/// model has no idea what a reboot is.
fn int_241_executable_resource_rebooting_the_device(leshan: &Leshan) {
    leshan.execute("int-241", ENDPOINT, "/3/0/4");
}

/// Every response code this client can emit that a real server can actually provoke
/// (`task-092` AC#1).
///
/// The triage behind this — which codes are here, which are unreachable through Leshan's
/// REST API, and why each unreachable one stays a unit test — is recorded in
/// `CONFORMANCE.md` §10. The rule is the one the percent-encoding bug taught: a code
/// asserted only against our own encoder is an assertion about our opinion of the wire.
fn every_response_code_reachable_through_leshan(leshan: &Leshan) {
    const CASE: &str = "task-092";

    // 4.04 Not Found, both ways through dispatch: a missing resource of an object we have,
    // and an object absent from the model entirely.
    leshan.read_refused(CASE, ENDPOINT, "/3/0/99", "NOT_FOUND(404)");
    leshan.read_refused(CASE, ENDPOINT, "/9999/0/0", "NOT_FOUND(404)");

    // 4.05 Method Not Allowed: Write to a read-only resource, and Execute one that is not
    // executable. Manufacturer is R in C.1, so it serves for both.
    leshan.write_refused(
        CASE,
        ENDPOINT,
        "/3/0/0",
        Value::Str("nope"),
        "METHOD_NOT_ALLOWED(405)",
    );
    leshan.execute_refused(CASE, ENDPOINT, "/3/0/0", "METHOD_NOT_ALLOWED(405)");

    // 4.00 Bad Request — the right resource and type, a value the object refuses. A
    // lifetime of zero is not a lifetime.
    //
    // The obvious probe, writing a String to an Integer resource, never reaches the wire:
    // Leshan validates against its own model and answers HTTP 400 itself. A type mismatch
    // arriving over CoAP is therefore scripted-server territory, not this tier.
    leshan.write_refused(
        CASE,
        ENDPOINT,
        "/1/0/1",
        Value::Integer(0),
        "BAD_REQUEST(400)",
    );
    // Refused means unchanged: int-102 depends on the lifetime still being C.1's.
    let lifetime = leshan.read(CASE, ENDPOINT, "/1/0/1");
    if lifetime.value.as_deref() != Some(&C1_LIFETIME_S.to_string()) {
        leshan.fail(
            CASE,
            "Read /1/0/1 after a refused Write",
            "the lifetime unchanged — a refused Write must not take effect",
            &lifetime.raw,
        );
    }

    // 4.01 Unauthorized — Security /0 is never reachable through Device Management
    // (Core §6.3). Either 4.01 or 4.04 is conformant; answering with the contents is not.
    let security = leshan.read_refused(CASE, ENDPOINT, "/0/0/0", "(4");
    if security.status == "CONTENT(205)" {
        leshan.fail(
            CASE,
            "Read /0/0/0",
            "a refusal — the Security object must never answer a Read",
            &security.raw,
        );
    }
}

/// `LightweightM2M-1.1-int-102` — Registration Update.
///
/// Pass-criteria 1–3: the server writes `/1/0/1` = 20 s and receives 2.04, then receives an
/// UPDATE carrying that lifetime. Leshan's own registration record is the oracle for the
/// second half — it is what the client told it, not what the client believes.
fn int_102_registration_update(leshan: &Leshan) {
    leshan.write(
        "int-102",
        ENDPOINT,
        "/1/0/1",
        Value::Integer(INT_102_LIFETIME_S as i64),
    );
    leshan.wait_until(
        "int-102",
        "an Update carrying the new 20 s lifetime to reach Leshan",
        || {
            leshan
                .registrations()
                .contains(&format!("\"lifetime\":{INT_102_LIFETIME_S}"))
        },
    );
}

/// `LightweightM2M-1.1-int-104` — Registration Update Trigger.
///
/// Pass-criteria: the client receives `POST /1/0/8` and answers, and an UPDATE follows.
/// Leshan stamps `lastUpdate` on each registration update, so a stamp that moves is the
/// server-side evidence that the trigger reached the wire rather than only the object.
fn int_104_registration_update_trigger(leshan: &Leshan) {
    let before = leshan.last_update();
    leshan.execute("int-104", ENDPOINT, "/1/0/8");
    leshan.wait_until(
        "int-104",
        "a Registration Update to follow the trigger",
        || leshan.last_update() > before,
    );
}

/// `LightweightM2M-1.1-int-103` — Deregistration.
///
/// Pass-criteria 2 and 3: the client receives 2.02 Deleted (the client thread asserts that
/// by reaching `State::Stopped`) and is removed from the server's registration database.
///
/// Deviation from the case as written: step 1 executes `/1/0/4` Disable, which C.1 does not
/// include and this fixture does not implement. The de-registration itself — the part the
/// pass-criteria measure — is driven by the client shutting down instead.
fn int_103_deregistration(
    leshan: &Leshan,
    stop_tx: mpsc::Sender<()>,
    client: thread::JoinHandle<()>,
) {
    stop_tx.send(()).unwrap();
    client.join().expect("client thread panicked");
    leshan.wait_until(
        "int-103",
        "Leshan to drop the registration after De-register",
        || !leshan.is_registered(ENDPOINT),
    );
}
