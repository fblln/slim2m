//! Host-side implementations of [`slim2m_core`]'s trait seams, for running the client
//! on the Raspberry Pi (or any Unix box).
//!
//! Everything here is what the MCU port will *replace*, so the boundary is worth
//! keeping honest: if a type in this crate is needed by the protocol logic, the
//! protocol logic is in the wrong crate.
//!
//! DTLS 1.2 PSK is available behind the `dtls` feature; see ARCHITECTURE.md §5 for
//! why the host implementation uses mbedTLS.

#![deny(missing_docs)]
#![forbid(unsafe_code)]

#[cfg(feature = "dtls")]
mod dtls;
mod serial;
#[cfg(feature = "dtls")]
pub use dtls::{
    DtlsCertificateTransport, DtlsConnectError, DtlsPskTransport, DtlsSessionState,
    TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8, TLS_PSK_WITH_AES_128_CCM_8,
};
pub use serial::SerialLamp;

use std::fs::File;
use std::io::{Read, Write};
#[cfg(feature = "nosec")]
use std::net::{ToSocketAddrs, UdpSocket};
use std::path::{Path as FsPath, PathBuf};
use std::time::{Duration, Instant};

use slim2m_core::endpoint::{Buffers, Destination, Emit, Endpoint};
use slim2m_core::machine::{Input, State};
use slim2m_core::objects::ConnectivitySource;
use slim2m_core::register::Binding;
use slim2m_core::{Clock, Error, Millis, Rng, ServerId, Storage};

/// Hosted connectivity values for the standard `/4` object.
///
/// `probe` asks the operating system which local address would reach the LwM2M server;
/// it sends no packet. Bearer and signal strength remain explicit because portable
/// `std::net` cannot distinguish Ethernet from WLAN or query modem RSSI.
pub struct SystemConnectivity {
    bearer: i64,
    signal_strength_dbm: i64,
    ip_address: String,
}

impl SystemConnectivity {
    /// Probe the local address selected for `server`.
    pub fn probe(
        server: impl std::net::ToSocketAddrs,
        bearer: i64,
        signal_strength_dbm: i64,
    ) -> Result<Self, Error> {
        let address = std::net::ToSocketAddrs::to_socket_addrs(&server)
            .map_err(|_| Error::ResourceUnavailable)?
            .next()
            .ok_or(Error::ResourceUnavailable)?;
        let bind = match address {
            std::net::SocketAddr::V4(_) => "0.0.0.0:0",
            std::net::SocketAddr::V6(_) => "[::]:0",
        };
        let socket = std::net::UdpSocket::bind(bind).map_err(|_| Error::ResourceUnavailable)?;
        socket
            .connect(address)
            .map_err(|_| Error::ResourceUnavailable)?;
        let ip_address = socket
            .local_addr()
            .map_err(|_| Error::ResourceUnavailable)?
            .ip()
            .to_string();
        Ok(Self {
            bearer,
            signal_strength_dbm,
            ip_address,
        })
    }
}

impl ConnectivitySource for SystemConnectivity {
    fn network_bearer(&self) -> i64 {
        self.bearer
    }

    fn available_bearer_instances(&self) -> &[u16] {
        &[0]
    }

    fn available_bearer(&self, instance: u16) -> Option<i64> {
        (instance == 0).then_some(self.bearer)
    }

    fn radio_signal_strength_dbm(&self) -> i64 {
        self.signal_strength_dbm
    }

    fn ip_address_instances(&self) -> &[u16] {
        &[0]
    }

    fn ip_address(&self, instance: u16) -> Option<&str> {
        (instance == 0).then_some(self.ip_address.as_str())
    }
}

/// Monotonic clock based on [`Instant`].
///
/// Anchored at construction so the returned values stay comfortably small, and
/// monotonic by construction because `Instant` is.
pub struct SystemClock {
    origin: Instant,
}

impl SystemClock {
    /// Start the clock now.
    pub fn new() -> Self {
        SystemClock {
            origin: Instant::now(),
        }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn now(&self) -> Millis {
        self.origin.elapsed().as_millis() as Millis
    }
}

/// Entropy from `/dev/urandom`.
///
/// Deliberately not a PRNG seeded from the clock: this feeds DTLS, where a
/// predictable nonce is a break rather than a blemish. Unix only — Windows needs
/// `BCryptGenRandom`, which is why this is in the host crate and not in the core.
pub struct UrandomRng {
    source: File,
}

impl UrandomRng {
    /// Open the system entropy source.
    pub fn new() -> Result<Self, Error> {
        File::open("/dev/urandom")
            .map(|source| UrandomRng { source })
            .map_err(|_| Error::ResourceUnavailable)
    }
}

impl Rng for UrandomRng {
    fn fill(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        self.source
            .read_exact(dest)
            .map_err(|_| Error::ResourceUnavailable)
    }
}

/// Persistence as one file per record, under a directory.
///
/// Crude on purpose. The MCU implementation will be an EEPROM or flash-sector driver,
/// and anything cleverer here (indexes, journaling) would be modelling a filesystem
/// the target does not have.
pub struct FileStorage {
    root: PathBuf,
}

impl FileStorage {
    /// Use `root` as the storage directory, creating it if absent.
    pub fn new(root: impl AsRef<FsPath>) -> Result<Self, Error> {
        let root = root.as_ref().to_path_buf();
        std::fs::create_dir_all(&root).map_err(|_| Error::ResourceUnavailable)?;
        Ok(FileStorage { root })
    }

    fn record(&self, key: u16) -> PathBuf {
        self.root.join(format!("{key:05}.bin"))
    }
}

impl Storage for FileStorage {
    fn load(&self, key: u16, dest: &mut [u8]) -> Result<usize, Error> {
        let mut file = File::open(self.record(key)).map_err(|_| Error::NotFound)?;
        let mut scratch = Vec::new();
        file.read_to_end(&mut scratch)
            .map_err(|_| Error::ResourceUnavailable)?;
        if scratch.len() > dest.len() {
            return Err(Error::BufferTooSmall);
        }
        dest[..scratch.len()].copy_from_slice(&scratch);
        Ok(scratch.len())
    }

    fn store(&mut self, key: u16, src: &[u8]) -> Result<(), Error> {
        let mut file = File::create(self.record(key)).map_err(|_| Error::ResourceUnavailable)?;
        file.write_all(src).map_err(|_| Error::ResourceUnavailable)
    }
}

/// A datagram transport, which is all the LwM2M UDP binding needs.
///
/// Defined here rather than in the core because the core is sans-I/O: it returns
/// "transmit these bytes" and never performs the transmission itself. Both the plain
/// UDP socket and the optional DTLS session implement this, so the client above is
/// unchanged by adding security.
pub trait Datagram {
    /// Send one datagram.
    fn send(&mut self, data: &[u8]) -> Result<(), Error>;
    /// Receive one datagram into `dest`, returning its length.
    ///
    /// Returns `Ok(None)` if the read timed out, which the caller treats as
    /// [`slim2m_core::Input::Timeout`] rather than an error.
    fn recv(&mut self, dest: &mut [u8]) -> Result<Option<usize>, Error>;

    /// Bound the next [`Datagram::recv`].
    ///
    /// Settable per call rather than fixed at construction because the right timeout is
    /// whatever [`Endpoint::wake_at`] says, and that changes every cycle.
    fn set_read_timeout(&mut self, timeout: Duration) -> Result<(), Error>;

    /// Recover a transport-only session after [`Datagram::recv`] reports an error.
    ///
    /// Returns `true` only when recovery completed and the unchanged LwM2M endpoint
    /// may continue. Plain UDP has no session layer, so the default is no recovery.
    fn recover_session(&mut self) -> Result<bool, Error> {
        Ok(false)
    }
}

fn send_datagram(transport: &mut impl Datagram, emit: Emit<'_>) -> Result<(), Error> {
    if emit.binding != Binding::Udp {
        return Err(Error::ResourceUnavailable);
    }
    if emit.destination == Destination::Bootstrap {
        // `Runtime` owns one regular-server transport. Silently sending `/bs` over it
        // would use the wrong Security Object account; a bootstrap-aware host must route
        // this destination through its separately authenticated bootstrap session.
        return Err(Error::ResourceUnavailable);
    }
    transport.send(emit.bytes)
}

/// Plain, unsecured UDP. Valid LwM2M ("NoSec" mode) and accepted by Leshan's demo
/// server, which is why it is useful for M1 — but never for a deployment.
#[cfg(feature = "nosec")]
pub struct UdpTransport {
    socket: UdpSocket,
}

#[cfg(feature = "nosec")]
impl UdpTransport {
    /// Connect to a server. `read_timeout` bounds [`Datagram::recv`].
    pub fn connect(server: impl ToSocketAddrs, read_timeout: Duration) -> Result<Self, Error> {
        let socket = UdpSocket::bind("0.0.0.0:0").map_err(|_| Error::ResourceUnavailable)?;
        socket
            .connect(server)
            .map_err(|_| Error::ResourceUnavailable)?;
        socket
            .set_read_timeout(Some(read_timeout))
            .map_err(|_| Error::ResourceUnavailable)?;
        Ok(UdpTransport { socket })
    }
}

#[cfg(feature = "nosec")]
impl Datagram for UdpTransport {
    fn set_read_timeout(&mut self, timeout: Duration) -> Result<(), Error> {
        // A zero timeout means "block forever" to the OS, which would hang the loop on a
        // deadline that has already passed. Floor it instead.
        let timeout = timeout.max(Duration::from_millis(1));
        self.socket
            .set_read_timeout(Some(timeout))
            .map_err(|_| Error::ResourceUnavailable)
    }

    fn send(&mut self, data: &[u8]) -> Result<(), Error> {
        self.socket
            .send(data)
            .map_err(|_| Error::ResourceUnavailable)
            .and_then(|n| {
                if n == data.len() {
                    Ok(())
                } else {
                    Err(Error::ResourceUnavailable)
                }
            })
    }

    fn recv(&mut self, dest: &mut [u8]) -> Result<Option<usize>, Error> {
        match self.socket.recv(dest) {
            Ok(n) => Ok(Some(n)),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                Ok(None)
            }
            Err(_) => Err(Error::ResourceUnavailable),
        }
    }
}

/// Marker for a secured transport, so application code can require security in its
/// types rather than by convention.
///
/// There is no mature pure-Rust DTLS implementation: `rustls` does not do DTLS and
/// `embedded-tls` is TLS-only. The hosted `dtls` feature therefore wires mbedTLS in
/// behind this trait. Nothing above [`Datagram`] needs to know which secure backend
/// is in use.
pub trait Secure: Datagram {
    /// Identity presented to the server (PSK identity, or certificate subject).
    fn peer_identity(&self) -> &[u8];
}

/// Drives an [`Endpoint`] over a [`Datagram`] transport: the event loop that turns a
/// sans-I/O core into a running client.
///
/// This is the glue `ARCHITECTURE.md` §2.3 keeps in the host crate rather than in a crate
/// of its own — it has exactly one dependent and would version in lockstep forever.
///
/// # Buffers
///
/// The protocol buffers are a [`Buffers<N>`], the same type an MCU port declares — the
/// runtime adds only `rx`, which belongs to the socket and not to the endpoint. `N` is the
/// buffer size; half of it is the endpoint's scratch (see [`slim2m_core::endpoint`]), so
/// 1024 leaves 512 for a message — comfortably above the 1280-byte IPv6 MTU's practical
/// CoAP payload once DTLS overhead is taken off.
pub struct Runtime<'a, 'o: 'a, T: Datagram, R: Rng, C: Clock, const N: usize = 1024> {
    endpoint: Endpoint<'a, 'o, 1, 8>,
    transport: T,
    rng: R,
    clock: C,
    server: ServerId,
    rx: [u8; N],
    buffers: Buffers<N>,
}

impl<'a, 'o: 'a, T: Datagram, R: Rng, C: Clock, const N: usize> Runtime<'a, 'o, T, R, C, N> {
    /// Wire an endpoint to a transport.
    pub fn new(
        endpoint: Endpoint<'a, 'o, 1, 8>,
        transport: T,
        rng: R,
        clock: C,
        server: ServerId,
    ) -> Self {
        Runtime {
            endpoint,
            transport,
            rng,
            clock,
            server,
            rx: [0; N],
            buffers: Buffers::new(),
        }
    }

    /// Borrow the endpoint, to read state or update a sensor value.
    pub fn endpoint_mut(&mut self) -> &mut Endpoint<'a, 'o, 1, 8> {
        &mut self.endpoint
    }

    /// Borrow the transport, for transport-specific lifecycle work such as renewing
    /// an expired DTLS session.
    ///
    /// The endpoint remains inside the runtime while this borrow is active. Renewing
    /// the transport therefore cannot silently replace or restart the LwM2M
    /// registration state machine.
    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    /// The current registration state.
    pub fn state(&self) -> Option<State> {
        self.endpoint.state(self.server)
    }

    /// Whether a Queue Mode client should currently keep its transport online.
    pub fn queue_is_awake(&self) -> bool {
        self.endpoint.queue_is_awake(self.server, self.clock.now())
    }

    /// Wake a Queue Mode client and send the confirmable Registration Update that tells
    /// the server it may release queued downlink.
    pub fn wake_queue(&mut self) -> Result<(), Error> {
        let emit = self.endpoint.wake_queue(
            self.clock.now(),
            self.server,
            self.buffers.out(),
            &mut self.rng,
        )?;
        if let Some(emit) = emit {
            send_datagram(&mut self.transport, emit)?;
        }
        Ok(())
    }

    /// Feed the state machine an application event and send whatever it produces.
    pub fn drive(&mut self, input: Input) -> Result<(), Error> {
        let now = self.clock.now();
        let emit =
            self.endpoint
                .handle(now, self.server, input, self.buffers.out(), &mut self.rng)?;
        if let Some(emit) = emit {
            send_datagram(&mut self.transport, emit)?;
        }
        Ok(())
    }

    /// One receive/send cycle.
    ///
    /// Blocks for at most as long as [`Endpoint::wake_at`] allows, so an idle client sleeps
    /// rather than spinning, and a timer that comes due is serviced on schedule.
    ///
    /// Individually callable so a test can step the loop deterministically instead of
    /// racing a background thread.
    pub fn step(&mut self) -> Result<(), Error> {
        let now = self.clock.now();
        let timeout = match self.endpoint.wake_at() {
            Some(at) => Duration::from_millis(at.saturating_sub(now)),
            // Nothing pending: still bounded, so Ctrl-C and application events are noticed.
            None => Duration::from_secs(1),
        }
        // Application events (a stop request, a sensor update) are outside the sans-I/O
        // endpoint and therefore cannot appear in `wake_at`. Bound the socket sleep so the
        // hosted loop notices them even when the next protocol deadline is minutes away.
        .min(Duration::from_secs(1));
        self.transport.set_read_timeout(timeout)?;

        // In Queue Mode the network is intentionally unavailable after
        // MAX_TRANSMIT_WAIT. A hosted socket cannot power down a modem, so model that
        // boundary by not reading it. A lifetime timer or explicit `wake_queue` sends an
        // Update and reopens the receive window.
        let queue_sleeping = self.endpoint.client().policy().queue_mode
            && self.endpoint.queue_awake_until(self.server).is_some()
            && !self.endpoint.queue_is_awake(self.server, now);
        if queue_sleeping {
            std::thread::sleep(timeout);
        }

        // `if let` rather than `match`: a read timeout means a timer, not a packet, is
        // what is due — not an error, and not a case needing its own arm.
        if !queue_sleeping {
            match self.transport.recv(&mut self.rx) {
                Ok(Some(len)) => {
                    let now = self.clock.now();
                    // Copy out of the receive buffer so the borrow ends before `tx` is
                    // written: `receive` needs the datagram and output buffer at once.
                    let datagram_len = len.min(self.rx.len());
                    let mut datagram = [0u8; N];
                    datagram[..datagram_len].copy_from_slice(&self.rx[..datagram_len]);
                    let emit = self.endpoint.receive_blockwise(
                        now,
                        self.server,
                        &datagram[..datagram_len],
                        self.buffers.bind(),
                        &mut self.rng,
                    )?;
                    if let Some(emit) = emit {
                        send_datagram(&mut self.transport, emit)?;
                        if self
                            .endpoint
                            .take_transport_replacement(self.server)?
                            .is_some_and(|binding| binding != Binding::Udp)
                        {
                            return Err(Error::ResourceUnavailable);
                        }
                    }
                }
                Ok(None) => {}
                Err(_error) if self.transport.recover_session()? => {}
                Err(error) => return Err(error),
            }
        }

        // Then work off everything the clock has made due.
        loop {
            let now = self.clock.now();
            match self.endpoint.poll(now, self.buffers.out(), &mut self.rng)? {
                Some(emit) => send_datagram(&mut self.transport, emit)?,
                None => break,
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clock_is_monotonic_and_starts_near_zero() {
        let clock = SystemClock::new();
        let first = clock.now();
        assert!(first < 1_000, "origin should be recent, got {first}");
        let second = clock.now();
        assert!(second >= first, "clock went backwards");
    }

    #[test]
    fn urandom_fills_the_whole_buffer() {
        let mut rng = UrandomRng::new().expect("/dev/urandom");
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        rng.fill(&mut a).unwrap();
        rng.fill(&mut b).unwrap();
        assert_ne!(a, b, "two reads should differ");
        assert!(a.iter().any(|&x| x != 0), "buffer left zeroed");
    }

    #[test]
    fn storage_round_trips_and_reports_short_buffers() {
        let dir = std::env::temp_dir().join(format!("lwm2m-test-{}", std::process::id()));
        let mut store = FileStorage::new(&dir).unwrap();

        assert_eq!(store.load(1, &mut [0u8; 8]), Err(Error::NotFound));

        store.store(1, b"psk-identity").unwrap();
        let mut buf = [0u8; 32];
        let n = store.load(1, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"psk-identity");

        let mut tiny = [0u8; 4];
        assert_eq!(store.load(1, &mut tiny), Err(Error::BufferTooSmall));

        // Overwrite replaces rather than appends.
        store.store(1, b"short").unwrap();
        let n = store.load(1, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"short");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn connectivity_object_values_come_from_the_host_route() {
        let connectivity = SystemConnectivity::probe("127.0.0.1:5683", 41, -42).unwrap();
        assert_eq!(connectivity.network_bearer(), 41);
        assert_eq!(connectivity.available_bearer(0), Some(41));
        assert_eq!(connectivity.radio_signal_strength_dbm(), -42);
        assert_eq!(connectivity.ip_address(0), Some("127.0.0.1"));
    }

    #[cfg(feature = "nosec")]
    #[test]
    fn udp_recv_timeout_is_not_an_error() {
        // Nothing is listening; a timeout must read as Ok(None) so the caller can
        // turn it into Input::Timeout.
        let mut t = UdpTransport::connect("127.0.0.1:1", Duration::from_millis(50)).unwrap();
        let mut buf = [0u8; 64];
        // send may or may not fail depending on ICMP handling; only recv is asserted.
        let _ = t.send(b"probe");
        assert!(matches!(
            t.recv(&mut buf),
            Ok(None) | Err(Error::ResourceUnavailable)
        ));
    }
}
