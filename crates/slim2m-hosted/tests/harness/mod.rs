//! The Eclipse Leshan test harness, shared by every tier-1 test.
//!
//! One JVM lifecycle, one HTTP client, one set of assertions. It exists because there were
//! three copies of all of that — `leshan.rs`, `leshan_dtls.rs` and `leshan_smartcity.rs`
//! each grew their own — and three copies of a harness drift: the ephemeral-port fix that
//! `leshan.rs` got after a false-ready failure never reached `leshan_dtls.rs`, which still
//! bound fixed ports and would still have raced.
//!
//! # What it hides
//!
//! Starting a JVM, allocating ports that nothing else holds, waiting for the REST API to
//! answer, HTTP/1.1 without a client crate, poking values out of Leshan's JSON, and
//! deleting the credential directory afterwards. A test that uses this says what it is
//! asserting about LwM2M and nothing about how a server is run.
//!
//! # Diagnostics are the other half of the job
//!
//! Every assertion here fails with the case it belongs to, the operation attempted, what
//! was expected, what arrived, and **the command to reproduce it** — see [`Leshan::fail`].
//! A tier-1 failure is usually read by someone who did not write the test and cannot see
//! the server, so "assertion failed: body.contains(...)" costs an hour that a printed
//! replay command does not.

#![allow(dead_code)] // Each test file uses a subset; the module is shared, not per-test.

use std::fmt::Write as _;
use std::fs::File;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// How long Leshan gets to expose its REST API before the test gives up on it.
const STARTUP_TIMEOUT: Duration = Duration::from_secs(45);
/// How long a `wait_until` condition gets. Generous: it covers a registration update
/// round trip on a loaded CI runner, and a test that waits is cheaper than one that flakes.
const CONDITION_TIMEOUT: Duration = Duration::from_secs(30);

/// Whether the caller explicitly opted out of the real-server tier.
///
/// Opting out is deliberately loud and deliberately explicit — a tier that silently skips
/// when a JVM is missing is a tier that rots (`AGENTS.md`).
pub fn skipped() -> bool {
    std::env::var_os("SLIM2M_SKIP_LESHAN").as_deref() == Some("1".as_ref())
}

/// A port nothing else currently holds.
///
/// Bound and immediately dropped, so there is a window in which something else could take
/// it. That race is still better than the fixed ports this replaced: an unrelated local
/// listener on 8080 once made the readiness check pass while the JVM's CoAP endpoint was
/// still down, which reads as a client bug rather than a harness one.
fn free_tcp_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .expect("reserve an ephemeral TCP port")
        .local_addr()
        .expect("inspect the reserved TCP port")
        .port()
}

fn free_udp_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .expect("reserve an ephemeral UDP port")
        .local_addr()
        .expect("inspect the reserved UDP port")
        .port()
}

/// How to start Leshan. Everything has a default that suits the common case.
pub struct LeshanBuilder {
    name: &'static str,
    models: Option<PathBuf>,
    isolated_work_dir: bool,
    extra_args: Vec<String>,
}

impl LeshanBuilder {
    /// Hand Leshan a folder of OMA DDF object models.
    ///
    /// Without this it decodes every resource of an object it does not know as a String
    /// and still answers 2.05 — so a test asserting a resource is an Integer passes
    /// against a client that encoded text. Any test that checks a *declared type* of a
    /// non-standard object needs this, or it is measuring Leshan's fallback.
    pub fn models(mut self, folder: impl AsRef<Path>) -> Self {
        self.models = Some(folder.as_ref().to_path_buf());
        self
    }

    /// Run the JVM in a scratch directory that is deleted afterwards.
    ///
    /// Leshan persists provisioned credentials below its working directory. Tests that
    /// provision a PSK need this, or maximum-size test keys accumulate in the source tree.
    pub fn isolated_work_dir(mut self) -> Self {
        self.isolated_work_dir = true;
        self
    }

    /// Pass through a Leshan flag this harness does not model, e.g. `["-cid", "6"]`.
    pub fn args<const N: usize>(mut self, args: [&str; N]) -> Self {
        self.extra_args
            .extend(args.iter().map(|arg| arg.to_string()));
        self
    }

    /// Start the JVM and wait for its REST API.
    pub fn start(self) -> Leshan {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let jar = std::env::var_os("LESHAN_JAR")
            .map(PathBuf::from)
            .unwrap_or_else(|| root.join("target/leshan-demo-server.jar"));
        assert!(
            jar.is_file(),
            "Leshan is mandatory for this tier but {} is absent.\n\
             Fix: `just leshan-fetch`, or set LESHAN_JAR to a demo-server jar.\n\
             To opt out of the whole tier — explicitly, never by default — set \
             SLIM2M_SKIP_LESHAN=1.",
            jar.display()
        );

        let log = root.join(format!("target/leshan-{}.log", self.name));
        let work = root.join(format!("target/leshan-{}-work", self.name));
        let stdout = File::create(&log).unwrap_or_else(|error| {
            panic!(
                "could not create the Leshan log at {}: {error}",
                log.display()
            )
        });
        let stderr = stdout.try_clone().expect("clone the Leshan log handle");

        let web_port = free_tcp_port();
        let coap_port = free_udp_port();
        let coaps_port = free_udp_port();
        let working_dir = if self.isolated_work_dir {
            let _ = std::fs::remove_dir_all(&work);
            std::fs::create_dir_all(&work).expect("create the isolated Leshan work directory");
            work.clone()
        } else {
            // Californium writes a generated properties file into its working directory.
            // At the workspace root the repository already ignores it.
            root.clone()
        };

        let mut command = Command::new("java");
        command
            .arg("-jar")
            .arg(&jar)
            .args(["-wp", &web_port.to_string()])
            .args(["-lp", &coap_port.to_string()])
            .args(["-slp", &coaps_port.to_string()])
            // Every listener gets an ephemeral port, including the ones no test uses:
            // Leshan binds them all at startup and a collision is a startup failure.
            .args(["-jp", &free_udp_port().to_string()])
            .args(["-tp", &free_tcp_port().to_string()])
            .args(["-tsp", &free_tcp_port().to_string()])
            .args(&self.extra_args);
        if let Some(models) = &self.models {
            command.arg("-m").arg(models);
        }
        let child = command
            .current_dir(&working_dir)
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr))
            .spawn()
            .unwrap_or_else(|error| {
                panic!(
                    "Leshan is mandatory for this tier but Java could not start: {error}.\n\
                     Fix: install a JVM (Temurin 21 is what CI uses).\n\
                     To opt out explicitly, set SLIM2M_SKIP_LESHAN=1."
                )
            });

        let mut leshan = Leshan {
            child,
            log,
            work: self.isolated_work_dir.then_some(work),
            name: self.name,
            api: format!("127.0.0.1:{web_port}"),
            coap: format!("127.0.0.1:{coap_port}"),
            coaps: format!("127.0.0.1:{coaps_port}"),
        };

        let deadline = Instant::now() + STARTUP_TIMEOUT;
        loop {
            if leshan.get("/api/clients").is_ok() {
                return leshan;
            }
            // A JVM that has already exited will never answer; say so now rather than
            // spending the whole timeout on it.
            if let Some(status) = leshan.child.try_wait().expect("inspect the Leshan process") {
                panic!(
                    "Leshan exited with {status} during startup.\nIts log is {}",
                    leshan.log.display()
                );
            }
            assert!(
                Instant::now() < deadline,
                "Leshan did not expose its REST API within {} s.\nIts log is {}",
                STARTUP_TIMEOUT.as_secs(),
                leshan.log.display()
            );
            thread::sleep(Duration::from_millis(250));
        }
    }
}

/// A running Leshan demo server.
///
/// Killed and cleaned up on drop, including when a test panics — which is why the JVM is
/// owned by a value rather than started by a function.
pub struct Leshan {
    child: Child,
    log: PathBuf,
    work: Option<PathBuf>,
    name: &'static str,
    api: String,
    coap: String,
    coaps: String,
}

impl Drop for Leshan {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(work) = &self.work {
            let _ = std::fs::remove_dir_all(work);
        }
    }
}

impl Leshan {
    /// Start a server for the test file named `name`, which also names its log.
    pub fn named(name: &'static str) -> LeshanBuilder {
        LeshanBuilder {
            name,
            models: None,
            isolated_work_dir: false,
            extra_args: Vec::new(),
        }
    }

    /// `host:port` of the unsecured CoAP endpoint.
    pub fn coap(&self) -> &str {
        &self.coap
    }

    /// `host:port` of the DTLS endpoint.
    pub fn coaps(&self) -> &str {
        &self.coaps
    }

    /// Where the JVM's output went, for a failure message to point at.
    pub fn log_path(&self) -> &Path {
        &self.log
    }

    /// Fail with everything needed to understand and reproduce the failure.
    ///
    /// The standard this implements: a regression reports the case, the scenario, the
    /// expectation, the divergent stage, the values, and a replay command. Leshan's raw
    /// JSON is included because it is the oracle — if it disagrees with us we are wrong
    /// until proven otherwise, and the reader needs to see what it actually said.
    pub fn fail(&self, case: &str, scenario: &str, expectation: &str, actual: &str) -> ! {
        let mut message = String::new();
        let _ = write!(
            message,
            "\n\
             case:        {case}\n\
             scenario:    {scenario}\n\
             expected:    {expectation}\n\
             Leshan said: {actual}\n\
             server log:  {}\n\
             replay:      cargo test -p slim2m-hosted --features nosec --test {} -- --nocapture\n",
            self.log.display(),
            self.name,
        );
        panic!("{message}");
    }

    /// Every registration Leshan currently holds, as raw JSON.
    pub fn registrations(&self) -> String {
        self.get("/api/clients")
            .unwrap_or_else(|error| panic!("could not query Leshan registrations: {error}"))
    }

    /// Whether Leshan currently lists `endpoint`.
    pub fn is_registered(&self, endpoint: &str) -> bool {
        self.registrations().contains(endpoint)
    }

    /// Leshan's `lastUpdate` stamp for the first registration, in milliseconds.
    ///
    /// The server-side evidence that a Registration Update reached the wire, as opposed to
    /// the client merely believing it sent one.
    pub fn last_update(&self) -> u64 {
        let body = self.registrations();
        let (_, rest) = body
            .split_once("\"lastUpdate\":")
            .unwrap_or_else(|| panic!("no registration to read lastUpdate from: {body}"));
        rest.chars()
            .take_while(char::is_ascii_digit)
            .collect::<String>()
            .parse()
            .unwrap_or_else(|_| panic!("unparsable lastUpdate: {body}"))
    }

    /// Read a resource or object through Leshan's own decoder, asserting 2.05 Content.
    pub fn read(&self, case: &str, endpoint: &str, path: &str) -> Reading {
        let body = self
            .get(&format!("/api/clients/{endpoint}{path}"))
            .unwrap_or_else(|error| {
                self.fail(
                    case,
                    &format!("Read {path}"),
                    "a 200 from the REST API",
                    &error,
                )
            });
        let reading = Reading::parse(body);
        if reading.status != "CONTENT(205)" {
            self.fail(case, &format!("Read {path}"), "2.05 Content", &reading.raw);
        }
        reading
    }

    /// Read, expecting the client to refuse with a specific LwM2M code.
    ///
    /// Leshan answers HTTP 200 and puts the client's code inside, so a refusal is a
    /// successful request with an unsuccessful payload.
    pub fn read_refused(&self, case: &str, endpoint: &str, path: &str, code: &str) -> Reading {
        let body = self
            .get(&format!("/api/clients/{endpoint}{path}"))
            .unwrap_or_else(|error| {
                self.fail(
                    case,
                    &format!("Read {path}"),
                    "a 200 from the REST API",
                    &error,
                )
            });
        let reading = Reading::parse(body);
        if !reading.raw.contains(code) {
            self.fail(case, &format!("Read {path}"), code, &reading.raw);
        }
        reading
    }

    /// Write a single resource, asserting 2.04 Changed.
    pub fn write(&self, case: &str, endpoint: &str, path: &str, value: Value<'_>) {
        let reading = self.write_raw(case, endpoint, path, value);
        if reading.status != "CHANGED(204)" {
            self.fail(
                case,
                &format!("Write {path} = {}", value.render()),
                "2.04 Changed",
                &reading.raw,
            );
        }
    }

    /// Write a single resource, expecting the client to refuse with a specific code.
    pub fn write_refused(
        &self,
        case: &str,
        endpoint: &str,
        path: &str,
        value: Value<'_>,
        code: &str,
    ) {
        let reading = self.write_raw(case, endpoint, path, value);
        if !reading.raw.contains(code) {
            self.fail(
                case,
                &format!("Write {path} = {}", value.render()),
                code,
                &reading.raw,
            );
        }
    }

    fn write_raw(&self, case: &str, endpoint: &str, path: &str, value: Value<'_>) -> Reading {
        let resource = path.rsplit('/').next().unwrap_or("0");
        let body = format!(
            "{{\"id\":{resource},\"kind\":\"singleResource\",\"value\":{},\"type\":\"{}\"}}",
            value.render(),
            value.type_name()
        );
        let response = self
            .request(
                "PUT",
                &format!("/api/clients/{endpoint}{path}"),
                Some(&body),
            )
            .unwrap_or_else(|error| {
                self.fail(
                    case,
                    &format!("Write {path}"),
                    "a 200 from the REST API",
                    &error,
                )
            });
        Reading::parse(response)
    }

    /// Execute a resource, asserting 2.04 Changed.
    pub fn execute(&self, case: &str, endpoint: &str, path: &str) {
        let reading = self.execute_raw(case, endpoint, path);
        if reading.status != "CHANGED(204)" {
            self.fail(
                case,
                &format!("Execute {path}"),
                "2.04 Changed",
                &reading.raw,
            );
        }
    }

    /// Execute a resource, expecting the client to refuse with a specific code.
    pub fn execute_refused(&self, case: &str, endpoint: &str, path: &str, code: &str) {
        let reading = self.execute_raw(case, endpoint, path);
        if !reading.raw.contains(code) {
            self.fail(case, &format!("Execute {path}"), code, &reading.raw);
        }
    }

    fn execute_raw(&self, case: &str, endpoint: &str, path: &str) -> Reading {
        let response = self
            .request("POST", &format!("/api/clients/{endpoint}{path}"), None)
            .unwrap_or_else(|error| {
                self.fail(
                    case,
                    &format!("Execute {path}"),
                    "a 200 from the REST API",
                    &error,
                )
            });
        Reading::parse(response)
    }

    /// Establish an observation, asserting 2.05 Content.
    pub fn observe(&self, case: &str, endpoint: &str, path: &str) -> Reading {
        let response = self
            .request(
                "POST",
                &format!("/api/clients/{endpoint}{path}/observe"),
                None,
            )
            .unwrap_or_else(|error| {
                self.fail(
                    case,
                    &format!("Observe {path}"),
                    "a 200 from the REST API",
                    &error,
                )
            });
        let reading = Reading::parse(response);
        if reading.status != "CONTENT(205)" {
            self.fail(
                case,
                &format!("Observe {path}"),
                "2.05 Content",
                &reading.raw,
            );
        }
        reading
    }

    /// Discover, returning Leshan's parsed link list as raw JSON.
    pub fn discover(&self, case: &str, endpoint: &str, path: &str) -> String {
        self.get(&format!("/api/clients/{endpoint}{path}/discover"))
            .unwrap_or_else(|error| {
                self.fail(
                    case,
                    &format!("Discover {path}"),
                    "a 200 from the REST API",
                    &error,
                )
            })
    }

    /// Provision a PSK identity and key for `endpoint` in Leshan's security store.
    pub fn provision_psk(&self, endpoint: &str, identity: &str, key_hex: &str) {
        let body = format!(
            "{{\"endpoint\":\"{endpoint}\",\"tls\":{{\"mode\":\"psk\",\"details\":\
             {{\"identity\":\"{identity}\",\"key\":\"{key_hex}\"}}}}}}"
        );
        self.request("PUT", "/api/security/clients/", Some(&body))
            .unwrap_or_else(|error| panic!("could not provision a PSK in Leshan: {error}"));
    }

    /// Poll `condition` until it holds, or fail with `message` and the replay command.
    ///
    /// A deadline rather than a fixed sleep: the suite must not encode an assumption about
    /// how fast a JVM answers, and a sleep long enough to be safe on CI is dead time on a
    /// developer's machine.
    pub fn wait_until(&self, case: &str, message: &str, mut condition: impl FnMut() -> bool) {
        let deadline = Instant::now() + CONDITION_TIMEOUT;
        while !condition() {
            if Instant::now() >= deadline {
                self.fail(
                    case,
                    message,
                    &format!(
                        "the condition to hold within {} s",
                        CONDITION_TIMEOUT.as_secs()
                    ),
                    &self.registrations(),
                );
            }
            thread::sleep(Duration::from_millis(100));
        }
    }

    /// `GET` against the REST API.
    pub fn get(&self, path: &str) -> Result<String, String> {
        self.request("GET", path, None)
    }

    /// One HTTP/1.1 request against the REST API.
    ///
    /// Hand-rolled rather than pulled from a crate: it is a dozen lines against a
    /// localhost server that speaks `Connection: close`, and a test-only HTTP client is
    /// not worth a dependency the release build would also have to justify.
    pub fn request(&self, method: &str, path: &str, json: Option<&str>) -> Result<String, String> {
        let address = self
            .api
            .parse()
            .expect("the harness generated this address");
        let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(1))
            .map_err(|error| format!("connect: {error}"))?;
        stream
            .set_read_timeout(Some(Duration::from_secs(20)))
            .map_err(|error| format!("set read timeout: {error}"))?;
        let body = json.unwrap_or("");
        let api = &self.api;
        write!(
            stream,
            "{method} {path} HTTP/1.1\r\nHost: {api}\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .map_err(|error| format!("send: {error}"))?;
        let mut response = String::new();
        stream
            .read_to_string(&mut response)
            .map_err(|error| format!("receive: {error}"))?;
        let (head, body) = response
            .split_once("\r\n\r\n")
            .ok_or_else(|| format!("malformed HTTP response: {response}"))?;
        let status = head.lines().next().unwrap_or("");
        // 200 for reads and operations; 201/204 for the security-store writes.
        if !(status.starts_with("HTTP/1.1 200 ")
            || status.starts_with("HTTP/1.1 201 ")
            || status.starts_with("HTTP/1.1 204 "))
        {
            return Err(format!("{method} {path} -> {status}"));
        }
        Ok(body.to_string())
    }
}

/// A value to write, carrying its LwM2M type so the REST body cannot disagree with it.
///
/// Leshan validates a write against its own object model and answers HTTP 400 itself when
/// the type is wrong, so a mistyped body never reaches the wire — it fails as a harness
/// error that looks like a client bug. Pairing the value with its type name in one enum
/// removes the chance of writing `"type":"INTEGER"` beside a quoted string.
#[derive(Clone, Copy)]
pub enum Value<'a> {
    /// An LwM2M Integer.
    Integer(i64),
    /// An LwM2M String.
    Str(&'a str),
    /// An LwM2M Boolean.
    Bool(bool),
}

impl Value<'_> {
    fn render(&self) -> String {
        match self {
            Value::Integer(value) => value.to_string(),
            Value::Str(value) => format!("\"{value}\""),
            Value::Bool(value) => value.to_string(),
        }
    }

    fn type_name(&self) -> &'static str {
        match self {
            Value::Integer(_) => "INTEGER",
            Value::Str(_) => "STRING",
            Value::Bool(_) => "BOOLEAN",
        }
    }
}

/// One decoded response from Leshan's REST API.
///
/// Leshan's JSON is scanned for the three fields that matter rather than fully parsed: a
/// JSON parser is a dependency, and the alternative the tests used before this — raw
/// `body.contains("\"type\":\"STRING\"")` — is worse than either. It matches a substring
/// anywhere in the document, so an assertion about `/3/0/0` could be satisfied by a
/// different resource in an object-level read.
pub struct Reading {
    /// The LwM2M status Leshan reported, e.g. `CONTENT(205)`.
    pub status: String,
    /// The declared type, e.g. `STRING`. Absent on object-level reads.
    pub ty: Option<String>,
    /// The value as Leshan rendered it, with any JSON quoting removed.
    ///
    /// Note that Leshan renders an LwM2M Integer as a JSON *string*, so its 64-bit values
    /// survive JavaScript's number type on the way to its own UI. Stripping the quotes
    /// here means a test asserts `"86400"` once, not once per numeric type.
    pub value: Option<String>,
    /// The whole document, for assertions this type does not model and for diagnostics.
    pub raw: String,
}

impl Reading {
    fn parse(raw: String) -> Reading {
        Reading {
            status: field(&raw, "\"status\":").unwrap_or_default(),
            ty: field(&raw, "\"type\":"),
            value: field(&raw, "\"value\":"),
            raw,
        }
    }

    /// Whether the document mentions `needle` anywhere — for object-level reads, where
    /// there is no single value to name.
    pub fn contains(&self, needle: &str) -> bool {
        self.raw.contains(needle)
    }
}

/// The first JSON value following `key`, with surrounding quotes removed.
fn field(document: &str, key: &str) -> Option<String> {
    let (_, rest) = document.split_once(key)?;
    let rest = rest.trim_start();
    let value: String = if let Some(quoted) = rest.strip_prefix('"') {
        quoted.chars().take_while(|c| *c != '"').collect()
    } else {
        rest.chars()
            .take_while(|c| !matches!(c, ',' | '}' | ']'))
            .collect()
    };
    Some(value.trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    // The harness parses Leshan's answers, so it needs its own tests: a bug here reports
    // a client failure that did not happen, or hides one that did. These are the shapes
    // Leshan actually emits, captured from live runs.

    #[test]
    fn a_string_resource_is_parsed_into_its_status_type_and_value() {
        let reading = Reading::parse(
            "{\"status\":\"CONTENT(205)\",\"valid\":true,\"content\":{\"kind\":\
             \"singleResource\",\"id\":0,\"type\":\"STRING\",\"value\":\"slim2m\"}}"
                .to_string(),
        );
        assert_eq!(reading.status, "CONTENT(205)");
        assert_eq!(reading.ty.as_deref(), Some("STRING"));
        assert_eq!(reading.value.as_deref(), Some("slim2m"));
    }

    #[test]
    fn an_integer_is_unquoted_because_leshan_renders_it_as_a_json_string() {
        let reading = Reading::parse(
            "{\"status\":\"CONTENT(205)\",\"content\":{\"id\":1,\"type\":\"INTEGER\",\
             \"value\":\"86400\"}}"
                .to_string(),
        );
        assert_eq!(reading.value.as_deref(), Some("86400"));
    }

    #[test]
    fn a_boolean_is_parsed_from_its_unquoted_json_form() {
        let reading = Reading::parse(
            "{\"status\":\"CONTENT(205)\",\"content\":{\"type\":\"BOOLEAN\",\"value\":true}}"
                .to_string(),
        );
        assert_eq!(reading.ty.as_deref(), Some("BOOLEAN"));
        assert_eq!(reading.value.as_deref(), Some("true"));
    }

    #[test]
    fn a_refusal_carries_its_status_and_no_value() {
        let reading = Reading::parse(
            "{\"status\":\"METHOD_NOT_ALLOWED(405)\",\"valid\":true,\"success\":false}".to_string(),
        );
        assert_eq!(reading.status, "METHOD_NOT_ALLOWED(405)");
        assert_eq!(reading.value, None);
        assert!(reading.contains("405"));
    }

    #[test]
    fn a_written_value_carries_the_type_name_that_matches_it() {
        // The pairing is the point: Leshan rejects a mismatched body with HTTP 400 before
        // it reaches the wire, which surfaces as a client failure that never happened.
        assert_eq!(Value::Integer(20).render(), "20");
        assert_eq!(Value::Integer(20).type_name(), "INTEGER");
        assert_eq!(Value::Str("U").render(), "\"U\"");
        assert_eq!(Value::Str("U").type_name(), "STRING");
        assert_eq!(Value::Bool(false).render(), "false");
        assert_eq!(Value::Bool(false).type_name(), "BOOLEAN");
        assert_eq!(Value::Integer(-1).render(), "-1");
    }

    #[test]
    fn a_missing_field_is_absent_rather_than_empty() {
        let reading = Reading::parse("{\"status\":\"CONTENT(205)\"}".to_string());
        assert_eq!(reading.ty, None);
        assert_eq!(reading.value, None);
    }
}
