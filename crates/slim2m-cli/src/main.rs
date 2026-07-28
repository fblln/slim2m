//! A runnable LwM2M client.
//!
//! ```text
//! slim2m --server coaps://localhost:5684 --endpoint urn:imei:000000000000001 \
//!   --psk-identity device-1 --psk-key 00112233445566778899aabbccddeeff
//! ```
//!
//! Wires the three standard objects into a [`Client`], hands it to an [`Endpoint`], and
//! drives it with [`Runtime`]. That is the whole program — the protocol lives in
//! `slim2m-core` and the sockets in `slim2m-hosted`, which is the point of the layering
//! (`ARCHITECTURE.md` §2.3).
//!
//! The executable only exposes DTLS-PSK. NoSec remains available to the hosted
//! interoperability tests through an explicit test-only feature.

use std::io::IsTerminal;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use slim2m_core::endpoint::Endpoint;
use slim2m_core::machine::{Client, Input, Policy, State};
use slim2m_core::objects::{Device, PskCredentials, Security, Server};
use slim2m_core::register::Version;
use slim2m_core::{Error, Object, ServerId};
use slim2m_hosted::{DtlsPskTransport, Runtime, SystemClock, UrandomRng};

const USAGE: &str = "\
slim2m — a LwM2M 1.1/1.2 client

USAGE:
    slim2m [OPTIONS]

OPTIONS:
    --server <uri>      Secure LwM2M server                        [default: coaps://127.0.0.1:5684]
    --endpoint <name>   Endpoint Client Name                       [default: urn:slim2m:0001]
    --psk-identity <id> Provisioned PSK identity                   [required]
    --psk-key <hex>     Provisioned PSK bytes as hexadecimal       [required]
    --lifetime <secs>   Registration lifetime                      [default: 300]
    --lwm2m <version>   Protocol version to advertise: 1.1 or 1.2  [default: 1.2, falls back to 1.1]
    --once              Register, report, de-register, exit. For scripting and smoke tests.
    -h, --help          This text
";

struct Args {
    server: String,
    endpoint: String,
    lifetime_s: u32,
    version: Version,
    once: bool,
    psk_identity: Option<String>,
    psk_key: Option<String>,
}

impl Default for Args {
    fn default() -> Args {
        Args {
            server: "coaps://127.0.0.1:5684".into(),
            endpoint: "urn:slim2m:0001".into(),
            lifetime_s: 300,
            // Start at the newest version. Endpoint falls back immediately to 1.1 when a
            // server answers 4.12, as Leshan's demo currently does.
            version: Version::V1_2,
            once: false,
            psk_identity: None,
            psk_key: None,
        }
    }
}

/// Parse the command line by hand.
///
/// `std::env::args` rather than a parser crate: four flags do not justify a dependency,
/// and this crate exists precisely to keep dependencies out of `slim2m-hosted`.
fn parse() -> Result<Option<Args>, String> {
    let mut args = Args::default();
    let mut argv = std::env::args().skip(1);
    while let Some(flag) = argv.next() {
        let mut value = || argv.next().ok_or(format!("{flag} needs a value"));
        match flag.as_str() {
            "-h" | "--help" => return Ok(None),
            "--server" => args.server = value()?,
            "--endpoint" => args.endpoint = value()?,
            "--psk-identity" => args.psk_identity = Some(value()?),
            "--psk-key" => args.psk_key = Some(value()?),
            "--lifetime" => {
                let text = value()?;
                args.lifetime_s = text
                    .parse()
                    .map_err(|_| format!("--lifetime wants a number, got {text:?}"))?;
            }
            "--lwm2m" => {
                args.version = match value()?.as_str() {
                    "1.1" => Version::V1_1,
                    "1.2" => Version::V1_2,
                    other => return Err(format!("--lwm2m wants 1.1 or 1.2, got {other:?}")),
                }
            }
            "--once" => args.once = true,
            other => return Err(format!("unknown option {other:?}")),
        }
    }
    Ok(Some(args))
}

/// Strip the secure scheme and default the DTLS port.
fn socket_address(uri: &str) -> Result<String, String> {
    let rest = match uri.split_once("://") {
        Some(("coaps", rest)) => rest,
        Some(("coap", _)) => return Err("coap:// NoSec is disabled in the default build".into()),
        Some((scheme, _)) => return Err(format!("unsupported scheme {scheme:?}")),
        None => uri,
    };
    let rest = rest.trim_end_matches('/');
    if rest.is_empty() {
        return Err("no host in --server".into());
    }
    Ok(match rest.rsplit_once(':') {
        // An IPv6 literal has colons of its own; only treat the tail as a port if it is one.
        Some((_, port)) if port.chars().all(|c| c.is_ascii_digit()) && !port.is_empty() => {
            rest.to_string()
        }
        _ => format!("{rest}:5684"),
    })
}

fn decode_hex(text: &str) -> Result<Vec<u8>, String> {
    if text.is_empty() || !text.len().is_multiple_of(2) {
        return Err("--psk-key must contain a non-empty even number of hex digits".into());
    }
    text.as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let digit = |byte: u8| match byte {
                b'0'..=b'9' => Ok(byte - b'0'),
                b'a'..=b'f' => Ok(byte - b'a' + 10),
                b'A'..=b'F' => Ok(byte - b'A' + 10),
                _ => Err("--psk-key contains a non-hexadecimal character".to_string()),
            };
            Ok((digit(pair[0])? << 4) | digit(pair[1])?)
        })
        .collect()
}

fn main() -> ExitCode {
    let args = match parse() {
        Ok(None) => {
            print!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Ok(Some(args)) => args,
        Err(message) => {
            eprintln!("slim2m: {message}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };

    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("slim2m: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: Args) -> Result<(), String> {
    let address = socket_address(&args.server)?;
    let server_id = ServerId::new(1).map_err(describe)?;
    let identity = args
        .psk_identity
        .as_deref()
        .ok_or("--psk-identity is required")?;
    let key_text = args.psk_key.as_deref().ok_or("--psk-key is required")?;
    let key = decode_hex(key_text)?;
    let credentials = PskCredentials::new(identity.as_bytes(), &key).map_err(describe)?;

    // The object tree. Borrowed by the client for its whole life, which is what keeps the
    // core allocation-free: these live on the stack of `run`.
    let mut security = Security::psk(
        // Leaked so the object can hold a &'static str without an allocator in the core.
        // One leak, at startup, for the process lifetime — cheaper than threading a
        // lifetime through every object for a value that never dies.
        Box::leak(args.server.clone().into_boxed_str()),
        1,
        &credentials,
    );
    let mut server = Server::new(1, args.lifetime_s);
    let mut device = Device::new("slim2m", "reference", "0001");
    let mut objects: [&mut dyn Object; 3] = [&mut security, &mut server, &mut device];

    let policy = Policy {
        lifetime_s: args.lifetime_s,
        ..Policy::default()
    };
    let client: Client<'_, '_, 1, 8> = Client::new(&mut objects, policy);
    let endpoint_name: &str = Box::leak(args.endpoint.clone().into_boxed_str());
    let mut endpoint: Endpoint<'_, '_, 1, 8> = Endpoint::new(client, endpoint_name);
    endpoint.set_version(args.version);
    endpoint.add_server(server_id).map_err(describe)?;

    let transport = DtlsPskTransport::connect(&address, &credentials, Duration::from_millis(100))
        .map_err(|error| format!("DTLS handshake with {address} failed: {error:?}"))?;
    let rng = UrandomRng::new().map_err(describe)?;
    let mut runtime: Runtime<'_, '_, _, _, _, 1024> =
        Runtime::new(endpoint, transport, rng, SystemClock::new(), server_id);

    // Ctrl-C sets a flag rather than killing the process, so the client can de-register.
    // A registration left behind is a server-side leak that outlives the device.
    let stopping = Arc::new(AtomicBool::new(false));
    install_stop_watcher(Arc::clone(&stopping));

    eprintln!("slim2m: registering with {address} as {endpoint_name}");
    runtime.drive(Input::Start).map_err(describe)?;

    // `--once` must not wait forever on a server that never answers.
    let give_up_at = std::time::Instant::now() + Duration::from_secs(30);
    let mut announced = false;
    loop {
        runtime
            .step()
            .map_err(|e| format!("in the event loop: {}", describe(e)))?;

        match runtime.state() {
            Some(State::Registered) if !announced => {
                announced = true;
                eprintln!("slim2m: registered");
                if args.once {
                    break;
                }
            }
            Some(State::Failed) => {
                return Err("registration failed after every retry".into());
            }
            _ => {}
        }
        if stopping.load(Ordering::Relaxed) {
            break;
        }
        if args.once && std::time::Instant::now() >= give_up_at {
            return Err("timed out waiting to register".into());
        }
    }

    eprintln!("slim2m: de-registering");
    runtime
        .drive(Input::Stop)
        .map_err(|e| format!("sending de-register: {}", describe(e)))?;
    // Give the de-register a moment to be acknowledged, but do not hang on a server that
    // has already gone away.
    for _ in 0..20 {
        if matches!(runtime.state(), Some(State::Stopped)) {
            break;
        }
        runtime
            .step()
            .map_err(|e| format!("awaiting de-register ack: {}", describe(e)))?;
    }
    Ok(())
}

fn describe(error: Error) -> String {
    // `Error` has no Display: on AVR that would pull in core::fmt, which the core refuses
    // to pay for (ARCHITECTURE.md §4.2). Mapping it is the host's job.
    match error {
        Error::Malformed => "malformed message",
        Error::NotFound => "not found",
        Error::NotAllowed => "not allowed",
        Error::Unauthorized => "unauthorized",
        Error::UnsupportedFormat => "unsupported content format",
        Error::BufferTooSmall => "buffer too small",
        Error::CapacityExceeded => "a fixed-capacity table is full",
        Error::TypeMismatch => "wrong type for the resource",
        Error::ResourceUnavailable => "transport, clock or entropy unavailable",
        Error::Unimplemented => "not implemented yet",
        _ => "unknown error",
    }
    .to_string()
}

/// Stop cleanly on Ctrl-D, so the client can de-register instead of leaving a stale
/// registration on the server.
///
/// No `signal_hook` and no `unsafe`: a line on stdin is the portable stop signal available
/// without libc, and the event loop is already bounded by the socket read timeout.
///
/// **Only when stdin is a terminal.** Redirected from `/dev/null` — which is exactly how a
/// script or a smoke test runs this — a read returns EOF immediately, and treating that as
/// "stop" made the client quit before it had finished registering. Use `--once` for
/// non-interactive runs.
fn install_stop_watcher(stopping: Arc<AtomicBool>) {
    if !std::io::stdin().is_terminal() {
        return;
    }
    std::thread::spawn(move || {
        let mut line = String::new();
        if std::io::BufRead::read_line(&mut std::io::stdin().lock(), &mut line).is_ok() {
            stopping.store(true, Ordering::Relaxed);
        }
    });
}
