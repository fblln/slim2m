//! The seam between bytes and the LwM2M protocol: `bytes in → bytes out`.
//!
//! Everything else in this crate is a piece — [`crate::coap`] for the wire,
//! [`crate::machine::Client`] for lifecycle and observations, [`crate::exchange`] for
//! reliability, [`crate::model`] and [`crate::access`] for the data. Nothing joined them,
//! so `Client::handle` took an already-interpreted [`Input`] that nobody produced.
//! [`Endpoint`] is what produces it.
//!
//! # Still sans-I/O
//!
//! Every entry point decodes from a caller-supplied `&[u8]` and encodes into a
//! caller-supplied `&mut [u8]`, owning neither. `Endpoint` holds state — registration,
//! observations, message IDs, retransmission timers — but no byte buffers, so the RAM
//! budget stays visible in application code (`ARCHITECTURE.md` §3).
//!
//! It lives in the core rather than the host crate because dispatch is *protocol*: which
//! operation a request means, which rights apply, which observations a write disturbs. In
//! the host crate the MCU port would have to reimplement it (`ARCHITECTURE.md` §2.3).
//!
//! # The scratch convention
//!
//! Building a Register message needs somewhere to render the object list and each query
//! parameter before they become CoAP options and a payload. Rather than hide a buffer in
//! the struct, `Endpoint` splits the caller's `out` in half and uses the tail as scratch.
//! Every byte is still the caller's. Size `out` at twice the largest message you expect;
//! [`Endpoint::max_message_len`] reports what a given buffer yields.
//!
//! [`Buffers`] packages that decision: one const generic instead of three slices and the
//! halving rule. The storage is still a caller-declared object, so it still appears in the
//! application's linker map — what moves into the library is the *layout*, not the bytes.
//!
//! Register, Update, De-register, and Read at every data-model depth are implemented.
//! Write, Execute, Create, Delete, Discover, Write-Attributes and Observe answer 5.01
//! rather than pretending — each has its own task in M6 and M7.

use crate::access::{AccessControl, ServerId, SingleServer, Target};
use crate::attr::{AttrTable, Attributes};
use crate::binding::{select as select_binding, BindingSet};
use crate::blockwise::{select_block2, Block, Block1Outcome, Block1Receiver, TransferKey};
use crate::coap::{method, option, Encoder, Message, Type};
use crate::exchange::{Dedup, Retransmit, Retransmitter, Seen};
use crate::exec::Arguments;
use crate::format::{negotiate, parse_plain_text, write_plain_text, ContentFormat};
use crate::link::{LinkList, Writer};
use crate::machine::{Action, Client, Input, State};
use crate::model::resource_instance_ids;
use crate::model::Object;
use crate::model::{check_access, instance_ids, Operation, ResourceValue};
use crate::notification::NotificationStore;
#[cfg(feature = "cbor")]
use crate::notification::{HistoricalNotification, MAX_HISTORICAL_PATHS};
use crate::register::{
    validate_profile_id, write_register_query, Binding, RegisterParams, Version,
};
use crate::response::{
    classify_register, classify_update, codes, error_for, Code, RegistrationOutcome,
};
#[cfg(feature = "cbor")]
use crate::senml::{SenmlDecoder, SenmlEncoder, SenmlFetchDecoder, SenmlRecord};
#[cfg(feature = "json")]
use crate::senml_json::{JsonDecoder, JsonEncoder, JsonRecord};
use crate::tlv::{TlvDecoder, TlvEncoder};
use crate::{Error, Millis, Path, Rng};

/// Maximum length of a registration location, as returned in `Location-Path`.
///
/// Leshan issues short handles like `/rd/rMAqSDLpvj`. 64 bytes is generous and bounds the
/// one piece of server-controlled text the client must remember across messages.
pub const MAX_LOCATION_LEN: usize = 64;
/// Longest Alternate Path accepted by [`Endpoint::set_alternate_path`].
pub const MAX_ALTERNATE_PATH_LEN: usize = 63;
/// CoAP `MAX_TRANSMIT_WAIT` for the default RFC 7252 transmission parameters.
pub const MAX_TRANSMIT_WAIT_MS: Millis = 93_000;

/// Security state of the active transport session.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TransportSecurity {
    /// CoAP without a security session; the source address identifies the registration.
    NoSec,
    /// A DTLS session identifies the client independently of its current source address.
    Dtls,
}

/// Confirmable messages that may be outstanding at once.
///
/// RFC 7252's `NSTART` is 1, but a client with several servers plus notifications wants
/// more than one in flight.
const MAX_OUTSTANDING: usize = 4;
const MAX_SEND_PATHS: usize = 8;

/// Message IDs remembered for deduplication.
const DEDUP_ENTRIES: usize = 8;

/// Default number of `(server, path)` notification-attribute sets retained by an endpoint.
pub const DEFAULT_ATTRIBUTE_ENTRIES: usize = 16;
const FRESHNESS_PATHS: usize = 8;
#[cfg(feature = "cbor")]
const MAX_COMPOSITE_PATHS: usize = 8;
const ECHO_LIFETIME_MS: Millis = 30_000;

/// Bytes of `out` reserved as scratch, as a fraction. See the module docs.
const SCRATCH_DIVISOR: usize = 2;

/// Largest RFC 7959 UDP block that leaves room for CoAP response options.
const fn response_block_szx(out_len: usize) -> u8 {
    let usable = (out_len - out_len / SCRATCH_DIVISOR).saturating_sub(64);
    let mut szx = 0;
    while szx < 6 && (1usize << (szx + 5)) <= usable {
        szx += 1;
    }
    szx
}

fn echo_value(bytes: &[u8]) -> Option<u64> {
    let bytes: [u8; 8] = bytes.try_into().ok()?;
    Some(u64::from_be_bytes(bytes))
}

fn is_bootstrap_finish(message: &Message<'_>) -> bool {
    let mut found = false;
    for option in message.options() {
        let Ok((number, value)) = option else {
            return false;
        };
        if number == option::URI_PATH {
            if found || value != b"bs" {
                return false;
            }
            found = true;
        }
    }
    found
}

/// Account/session to which an emitted datagram must be routed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Destination {
    /// A regular LwM2M Server identified by its Short Server ID.
    Server(ServerId),
    /// The distinct LwM2M Bootstrap-Server Account, which has no Short Server ID.
    Bootstrap,
}

/// A message to transmit, borrowing the caller's buffer.
#[derive(Debug)]
pub struct Emit<'a> {
    /// Which account and transport session the host must use.
    pub destination: Destination,
    /// Transport session on which the bytes must be sent.
    pub binding: Binding,
    /// The bytes to put on the wire.
    pub bytes: &'a [u8],
}

/// Caller-owned storage used while receiving Block1 requests.
pub struct BlockwiseBuffers<'a> {
    receiver: &'a mut Block1Receiver,
    body: &'a mut [u8],
    response: &'a mut [u8],
    max_szx: u8,
}

/// One typed Bootstrap-Pack record retained in caller-owned transaction metadata.
#[cfg(feature = "cbor")]
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct BootstrapPackRecord<'a> {
    path: Path,
    value: ResourceValue<'a>,
}

impl<'a> BlockwiseBuffers<'a> {
    /// Bind transfer metadata, complete-body storage, and response storage for one call.
    pub fn new(
        receiver: &'a mut Block1Receiver,
        body: &'a mut [u8],
        response: &'a mut [u8],
    ) -> Self {
        Self {
            receiver,
            body,
            response,
            max_szx: 6,
        }
    }

    /// Restrict the largest accepted fragment (0 = 16 bytes, 6 = 1024 bytes).
    pub fn with_max_szx(mut self, max_szx: u8) -> Self {
        self.max_szx = max_szx;
        self
    }
}

/// Owning counterpart of [`BlockwiseBuffers`]: the caller declares one, the library
/// decides the layout.
///
/// The sans-I/O rule is that the RAM budget must be visible in application code, not that
/// the integrator must know how `Endpoint` divides a slice. `Buffers` keeps the first and
/// drops the second: `N` is the only number to pick, and the scratch reservation, the
/// separate complete-body storage and the Block1 metadata all follow from it.
/// Costs `2 * N + size_of::<Block1Receiver>()`, all of it in the caller's object.
///
/// ```
/// # use slim2m_core::endpoint::Buffers;
/// let mut buffers = Buffers::<512>::new();
/// assert_eq!(buffers.max_message_len(), 256);
/// ```
pub struct Buffers<const N: usize = 512> {
    receiver: Block1Receiver,
    body: [u8; N],
    response: [u8; N],
}

/// Enough for Register, Read and small notifications; no blockwise headroom.
/// Matches the response buffer in the worked RAM profile (`ARCHITECTURE.md` §12).
pub type MinimalBuffers = Buffers<256>;

/// Sized against the 1280-byte IPv6 MTU's practical CoAP payload once DTLS overhead is
/// taken off. What `slim2m-hosted::Runtime` uses.
pub type DatagramBuffers = Buffers<1024>;

impl<const N: usize> Default for Buffers<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Buffers<N> {
    /// Zeroed storage, no active transfer.
    pub const fn new() -> Self {
        Self {
            receiver: Block1Receiver::new(),
            body: [0; N],
            response: [0; N],
        }
    }

    /// The output buffer alone, for the entry points that take `out: &mut [u8]`.
    pub fn out(&mut self) -> &mut [u8] {
        &mut self.response
    }

    /// Bind all three for [`Endpoint::receive_blockwise`].
    pub fn bind(&mut self) -> BlockwiseBuffers<'_> {
        BlockwiseBuffers::new(&mut self.receiver, &mut self.body, &mut self.response)
    }

    /// The largest message these buffers can build, after the scratch reservation.
    pub const fn max_message_len(&self) -> usize {
        N - N / SCRATCH_DIVISOR
    }
}

/// What an operation produced: a response code, how many bytes it rendered into the
/// caller's buffer, and the format those bytes are in.
///
/// This was a bare `(Code, usize, ContentFormat)` while dispatch lived in one file. Once
/// `endpoint` became a directory module the tuple started crossing module boundaries —
/// `devicemgmt` to `read` to `bootstrap` to `inbound` — and three positional fields are
/// exactly the shape that gets silently transposed. The fields carry their own names now.
///
/// `len` is meaningful only when `code` indicates success; `format` is retained even on
/// failure because several callers answer with the negotiated format rather than falling
/// back to plain text, and which one they chose is part of the answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Answer {
    pub(super) code: Code,
    pub(super) len: usize,
    pub(super) format: ContentFormat,
}

impl Answer {
    /// A 2.05 Content carrying `len` rendered bytes.
    pub(super) const fn content(len: usize, format: ContentFormat) -> Self {
        Self {
            code: codes::CONTENT,
            len,
            format,
        }
    }

    /// A response that rendered no payload. The format is explicit rather than assumed:
    /// callers differ on whether a failure keeps the negotiated format or reverts.
    pub(super) const fn empty(code: Code, format: ContentFormat) -> Self {
        Self {
            code,
            len: 0,
            format,
        }
    }
}

#[derive(Clone, Copy)]
struct ResponseBody {
    len: usize,
    format: ContentFormat,
    observe: Option<u32>,
    location: Option<Path>,
    block1: Option<Block>,
    block2: Option<Block>,
    echo: Option<u64>,
}

impl ResponseBody {
    const EMPTY: ResponseBody = ResponseBody {
        len: 0,
        format: ContentFormat::PlainText,
        observe: None,
        location: None,
        block1: None,
        block2: None,
        echo: None,
    };
}

/// The registration location a server handed back, e.g. `rd/rMAqSDLpvj`.
///
/// Fixed-size and inline: it is at most [`MAX_LOCATION_LEN`] bytes and belongs to the
/// endpoint's own state, not to a caller buffer, because it must outlive the datagram it
/// arrived in.
#[derive(Clone, Copy)]
struct Location {
    bytes: [u8; MAX_LOCATION_LEN],
    len: u8,
    /// Number of `Location-Path` segments, so they can be re-emitted as separate options.
    segments: u8,
}

impl Location {
    const EMPTY: Location = Location {
        bytes: [0; MAX_LOCATION_LEN],
        len: 0,
        segments: 0,
    };

    /// Collect the `Location-Path` options of a 2.01 response, joined with `/`.
    fn from_response(message: &Message<'_>) -> Result<Location, Error> {
        let mut out = Location::EMPTY;
        for entry in message.options() {
            let (number, value) = entry?;
            if number != option::LOCATION_PATH {
                continue;
            }
            let start = out.len as usize;
            let extra = value.len() + usize::from(out.segments > 0);
            if start + extra > MAX_LOCATION_LEN {
                return Err(Error::CapacityExceeded);
            }
            let mut at = start;
            if out.segments > 0 {
                out.bytes[at] = b'/';
                at += 1;
            }
            out.bytes[at..at + value.len()].copy_from_slice(value);
            out.len = (at + value.len()) as u8;
            out.segments += 1;
        }
        if out.segments == 0 {
            // Transport §6.4.3 requires the location; without it Update and De-register
            // have nowhere to go, so accepting the registration would be a lie.
            return Err(Error::Malformed);
        }
        Ok(out)
    }

    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.bytes[..self.len as usize]).unwrap_or("")
    }

    fn is_set(&self) -> bool {
        self.segments > 0
    }
}

/// Per-server state the endpoint keeps beyond what [`Client`] tracks.
#[derive(Clone, Copy)]
struct Registration {
    server: ServerId,
    /// Binding fixed for the lifetime of the current Transport Session.
    current_binding: Binding,
    /// Execute-triggered replacement applied by the host after sending the response.
    pending_binding: Option<Binding>,
    /// Core §6.2.1.1 Registration Priority Order; lower values register first.
    priority: Option<u16>,
    location: Location,
    version: Version,
    /// Message ID of the request currently in flight, so its response can be recognised.
    in_flight: Option<(u16, Action)>,
    /// Action deferred until the Bootstrap-Finish response has been emitted.
    pending_action: Option<Action>,
    /// When this server's lifecycle timer next expires.
    ///
    /// Per server and *replaced* on every step, never min-accumulated: a single shared
    /// deadline keeps whichever value was earliest, so the already-past Register deadline
    /// would survive registration and fire Timeout on every poll — a tight loop that
    /// sends Updates until the socket buffer gives out.
    wake_at: Option<Millis>,
    /// Create/Delete happened after the last object list sent to this server.
    object_list_dirty: bool,
    /// A Server-object trigger or lifetime change requires an Update after its response.
    update_triggered: bool,
    /// The in-flight Update carries an object list and must reproduce it on retry.
    update_includes_objects: bool,
    /// End of the Queue Mode online window, extended by every message to or from this
    /// server. `None` when Queue Mode is disabled or no activity has occurred.
    queue_awake_until: Option<Millis>,
    /// Active client-originated Block1 body, regenerated into caller scratch per block.
    block1: Option<OutboundBlock1>,
    /// Outstanding RFC 9175 Echo nonce and its freshness deadline.
    echo_challenge: Option<(u64, Millis)>,
    /// Consumed nonce retained only to deduplicate the exact accepted request.
    accepted_echo: Option<(u64, u16, Millis)>,
}

#[derive(Clone, Copy)]
struct OutboundBlock1 {
    action: Action,
    token: [u8; 2],
    offset: usize,
    total: usize,
    last_len: usize,
    szx: u8,
}

#[derive(Clone, Copy)]
struct PendingNotification {
    id: u16,
    server: ServerId,
    path: Path,
    format: ContentFormat,
    confirmable: bool,
    token: [u8; 8],
    token_len: u8,
    sequence: u32,
    composite: bool,
    historical_key: Option<u32>,
}

#[derive(Clone, Copy)]
struct PendingSend {
    id: u16,
    server: ServerId,
    paths: [Path; MAX_SEND_PATHS],
    times: [Option<f64>; MAX_SEND_PATHS],
    len: u8,
}

impl PendingSend {
    fn paths(&self) -> &[Path] {
        &self.paths[..self.len as usize]
    }

    #[cfg(feature = "cbor")]
    fn time(&self, index: usize) -> Option<f64> {
        self.times[index]
    }

    #[cfg(feature = "cbor")]
    fn is_duplicate(&self, index: usize) -> bool {
        (0..index).any(|earlier| {
            self.paths[earlier] == self.paths[index] && self.times[earlier] == self.times[index]
        })
    }
}

impl PendingNotification {
    fn token(&self) -> &[u8] {
        &self.token[..self.token_len as usize]
    }
}

/// Joins the CoAP layer to the LwM2M layer.
///
/// `S` is the maximum number of servers and `O` the maximum number of observations, both
/// forwarded to the inner [`Client`]. `A` is the Access Control policy; it defaults to
/// zero-sized [`SingleServer`] for the legal one-server case.
pub struct Endpoint<
    'a,
    'o: 'a,
    const S: usize = 1,
    const O: usize = 8,
    A: AccessControl = SingleServer,
    const T: usize = DEFAULT_ATTRIBUTE_ENTRIES,
> {
    client: Client<'a, 'o, S, O>,
    access: A,
    registrations: [Option<Registration>; S],
    retransmit: Retransmitter<MAX_OUTSTANDING>,
    dedup: [Dedup<DEDUP_ENTRIES>; S],
    endpoint_name: &'a str,
    alternate_path: Option<&'a str>,
    profile_id: Option<&'a str>,
    default_version: Version,
    next_id: u16,
    next_observe: u32,
    notifications: [Option<PendingNotification>; MAX_OUTSTANDING],
    pending_send: Option<PendingSend>,
    attributes: AttrTable<T>,
    response_location: Option<Path>,
    supported_bindings: BindingSet,
    freshness_paths: [Option<Path>; FRESHNESS_PATHS],
    notification_store: Option<&'a mut dyn NotificationStore>,
    bootstrap_pack_request: bool,
}

impl Registration {
    /// The action awaiting `id`, if that is the message currently in flight.
    fn action_for(&self, id: u16) -> Option<Action> {
        self.in_flight
            .filter(|(in_flight, _)| *in_flight == id)
            .map(|(_, action)| action)
    }

    /// Retire the in-flight request, returning its message ID so the caller can ack it.
    ///
    /// Clearing `update_includes_objects` belongs here rather than at the call site: an
    /// Update that carried an object list has finished carrying it the moment its request
    /// is retired, and separating the two invites a retry that reproduces a stale list.
    fn take_in_flight(&mut self) -> Option<u16> {
        self.update_includes_objects = false;
        self.in_flight.take().map(|(id, _)| id)
    }

    /// Extend the Queue Mode online window past `now`.
    fn stay_awake_from(&mut self, now: Millis) {
        self.queue_awake_until = Some(now.saturating_add(MAX_TRANSMIT_WAIT_MS));
    }

    /// Whether the Queue Mode online window still covers `now`.
    fn is_awake_at(&self, now: Millis) -> bool {
        self.queue_awake_until
            .is_some_and(|deadline| now < deadline)
    }
}

impl<'a, 'o: 'a, const S: usize, const O: usize> Endpoint<'a, 'o, S, O, SingleServer> {
    /// Wrap a [`Client`], giving it an Endpoint Client Name to register with.
    pub fn new(client: Client<'a, 'o, S, O>, endpoint_name: &'a str) -> Self {
        Self::with_access_control(client, endpoint_name, SingleServer)
    }
}

impl<'a, 'o: 'a, const S: usize, const O: usize, A: AccessControl> Endpoint<'a, 'o, S, O, A> {
    /// Wrap a [`Client`] with the Access Control policy used for every server operation.
    pub fn with_access_control(
        client: Client<'a, 'o, S, O>,
        endpoint_name: &'a str,
        access: A,
    ) -> Self {
        Self::with_attribute_capacity(client, endpoint_name, access)
    }
}

mod bootstrap;
mod devicemgmt;
mod inbound;
mod read;
mod reporting;
mod wire;

#[cfg(test)]
mod tests;

impl<'a, 'o: 'a, const S: usize, const O: usize, A: AccessControl, const T: usize>
    Endpoint<'a, 'o, S, O, A, T>
{
    /// Wrap a [`Client`] with explicit Access Control and notification-attribute capacity.
    ///
    /// `T` bounds the total `(server, path)` attribute sets. The default [`Endpoint`]
    /// keeps sixteen entries; constrained deployments can name a smaller capacity in the
    /// type and construct it here rather than paying for unused reporting configuration.
    pub fn with_attribute_capacity(
        client: Client<'a, 'o, S, O>,
        endpoint_name: &'a str,
        access: A,
    ) -> Self {
        Endpoint {
            client,
            access,
            registrations: [None; S],
            retransmit: Retransmitter::new(),
            dedup: [Dedup::new(); S],
            endpoint_name,
            alternate_path: None,
            profile_id: None,
            default_version: Version::default(),
            next_id: 1,
            next_observe: 1,
            notifications: [None; MAX_OUTSTANDING],
            pending_send: None,
            attributes: AttrTable::new(),
            response_location: None,
            supported_bindings: BindingSet::UDP,
            freshness_paths: [None; FRESHNESS_PATHS],
            notification_store: None,
            bootstrap_pack_request: false,
        }
    }

    /// Attach caller-owned storage for offline historical notifications.
    ///
    /// The store owns every payload byte. The endpoint only retains small exchange
    /// metadata and enforces Core §7.3.2 queue limits.
    pub fn set_notification_store(&mut self, store: &'a mut dyn NotificationStore) {
        self.notification_store = Some(store);
    }

    /// Prefer the LwM2M 1.2 Bootstrap-Pack-Request for the next client bootstrap.
    ///
    /// A 4.xx/5.xx response automatically falls back to the ordinary Bootstrap-Request
    /// on the same Bootstrap Session, as Core §6.1.7.7 requires.
    pub fn set_bootstrap_pack_request(&mut self, enabled: bool) {
        self.bootstrap_pack_request = enabled;
    }

    /// Advertise a specific LwM2M version at registration.
    ///
    /// Defaults to the newest supported. Worth setting: Eclipse Leshan's demo server
    /// answers `4.12 Precondition Failed — "unsupported lwm2m version"` to `lwm2m=1.2`,
    /// so 1.1 is what actually interoperates today. Automatic fallback on 4.12 is
    /// version negotiation proper (Core §5.1, `task-030`).
    pub fn set_version(&mut self, version: Version) {
        self.default_version = version;
        for registration in self.registrations.iter_mut().flatten() {
            registration.version = version;
        }
    }

    /// Place the LwM2M data model below an Alternate Path such as `/lwm2m`.
    ///
    /// Transport §6.4.1 forbids numeric segments. The path is borrowed rather than
    /// copied, preserving the endpoint's no-allocation design.
    pub fn set_alternate_path(&mut self, path: &'a str) -> Result<(), Error> {
        validate_alternate_path(path)?;
        self.alternate_path = Some(path);
        self.mark_object_list_dirty();
        Ok(())
    }

    /// Configure one LwM2M 1.2 Profile ID for subsequent Register operations.
    pub fn set_profile_id(&mut self, profile_id: Option<&'a str>) -> Result<(), Error> {
        if let Some(profile_id) = profile_id {
            validate_profile_id(profile_id)?;
        }
        self.profile_id = profile_id;
        Ok(())
    }

    /// Declare transport bindings the host can actually open for future sessions.
    ///
    /// Changing this capability does not alter any current session or registration.
    pub fn set_supported_bindings(&mut self, bindings: BindingSet) -> Result<(), Error> {
        if bindings.is_empty() {
            return Err(Error::Malformed);
        }
        self.supported_bindings = bindings;
        Ok(())
    }

    /// Require an RFC 9175 Echo freshness proof for state-changing requests at `path`
    /// or below it.
    ///
    /// Applications choose sensitive paths because only they know whether a delayed
    /// operation is dangerous. Entries are bounded and duplicate configuration is
    /// idempotent.
    pub fn require_freshness(&mut self, path: Path) -> Result<(), Error> {
        if self
            .freshness_paths
            .iter()
            .flatten()
            .any(|entry| *entry == path)
        {
            return Ok(());
        }
        let slot = self
            .freshness_paths
            .iter_mut()
            .find(|entry| entry.is_none())
            .ok_or(Error::CapacityExceeded)?;
        *slot = Some(path);
        Ok(())
    }

    /// Return the configured Alternate Path, or `None` for the normal root.
    pub fn alternate_path(&self) -> Option<&str> {
        self.alternate_path
    }

    /// The largest message that can be built into a buffer of `len` bytes, after the
    /// scratch reservation described in the module docs.
    pub const fn max_message_len(len: usize) -> usize {
        len - len / SCRATCH_DIVISOR
    }

    /// Borrow the data model and registration state.
    pub fn client(&self) -> &Client<'a, 'o, S, O> {
        &self.client
    }

    /// Mutably borrow the data model, to update a sensor value.
    pub fn client_mut(&mut self) -> &mut Client<'a, 'o, S, O> {
        &mut self.client
    }

    /// Borrow the Access Control policy.
    pub fn access_control(&self) -> &A {
        &self.access
    }

    /// Mutably borrow the Access Control policy, for Bootstrap or Object `/2` updates.
    pub fn access_control_mut(&mut self) -> &mut A {
        &mut self.access
    }

    /// Register a server to talk to.
    pub fn add_server(&mut self, server: ServerId) -> Result<(), Error> {
        if self.find(server).is_some() {
            return Ok(());
        }
        self.client.add_server(server)?;
        let slot = self
            .registrations
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(Error::CapacityExceeded)?;
        *slot = Some(Registration {
            server,
            priority: None,
            location: Location::EMPTY,
            version: self.default_version,
            in_flight: None,
            pending_action: None,
            wake_at: None,
            object_list_dirty: false,
            update_triggered: false,
            update_includes_objects: false,
            queue_awake_until: None,
            block1: None,
            echo_challenge: None,
            accepted_echo: None,
            current_binding: Binding::Udp,
            pending_binding: None,
        });
        Ok(())
    }

    /// The registration state of a server, for tests and status reporting.
    pub fn state(&self, server: ServerId) -> Option<State> {
        self.client.state(server)
    }

    /// Binding fixed for the current Transport Session.
    pub fn current_binding(&self, server: ServerId) -> Option<Binding> {
        self.find(server)
            .map(|registration| registration.current_binding)
    }

    /// Apply and return an Execute-triggered transport replacement after its response
    /// has been sent on the old session.
    pub fn take_transport_replacement(
        &mut self,
        server: ServerId,
    ) -> Result<Option<Binding>, Error> {
        let registration = self.find_mut(server).ok_or(Error::NotFound)?;
        let replacement = registration.pending_binding.take();
        if let Some(binding) = replacement {
            registration.current_binding = binding;
        }
        Ok(replacement)
    }

    /// Set the registration lifetime requested from one server.
    pub fn set_lifetime(&mut self, server: ServerId, lifetime_s: u32) -> Result<(), Error> {
        let changed = self.client.lifetime_s(server) != Some(lifetime_s);
        self.client.set_lifetime(server, lifetime_s)?;
        if changed && self.client.state(server) == Some(State::Registered) {
            self.find_mut(server)
                .ok_or(Error::NotFound)?
                .update_triggered = true;
        }
        Ok(())
    }

    /// Set one server's optional Registration Priority Order.
    pub fn set_registration_priority(
        &mut self,
        server: ServerId,
        priority: Option<u16>,
    ) -> Result<(), Error> {
        self.find_mut(server).ok_or(Error::NotFound)?.priority = priority;
        Ok(())
    }

    /// Start the next stopped server in ascending Registration Priority Order.
    ///
    /// Servers without the optional priority are independent and are started through
    /// [`Endpoint::handle`] as before. Equal priorities are deterministically ordered by
    /// Short Server ID.
    pub fn start_next_registration<'b>(
        &mut self,
        now: Millis,
        out: &'b mut [u8],
        rng: &mut impl Rng,
    ) -> Result<Option<Emit<'b>>, Error> {
        let next = self
            .registrations
            .iter()
            .flatten()
            .filter(|registration| {
                registration.priority.is_some()
                    && self.client.state(registration.server) == Some(State::Stopped)
            })
            .min_by_key(|registration| {
                (
                    registration.priority.unwrap_or(u16::MAX),
                    registration.server.get(),
                )
            })
            .map(|registration| registration.server);
        match next {
            Some(server) => self.handle(now, server, Input::Start, out, rng),
            None => Ok(None),
        }
    }

    /// The registration location a server assigned, once registered.
    pub fn location(&self, server: ServerId) -> Option<&str> {
        self.find(server)
            .filter(|reg| reg.location.is_set())
            .map(|reg| reg.location.as_str())
    }

    /// End of this server's Queue Mode online window.
    pub fn queue_awake_until(&self, server: ServerId) -> Option<Millis> {
        if !self.client.policy().queue_mode {
            return None;
        }
        self.find(server)
            .and_then(|registration| registration.queue_awake_until)
    }

    /// Whether this Queue Mode transport session should currently remain online.
    pub fn queue_is_awake(&self, server: ServerId, now: Millis) -> bool {
        self.client.policy().queue_mode && self.find(server).is_some_and(|reg| reg.is_awake_at(now))
    }

    /// Announce that a Queue Mode client is awake by sending a confirmable Update.
    pub fn wake_queue<'b>(
        &mut self,
        now: Millis,
        server: ServerId,
        out: &'b mut [u8],
        rng: &mut impl Rng,
    ) -> Result<Option<Emit<'b>>, Error> {
        if !self.client.policy().queue_mode {
            return Err(Error::NotAllowed);
        }
        if self.client.state(server) != Some(State::Registered) {
            return Err(Error::ResourceUnavailable);
        }
        self.handle(now, server, Input::QueueAwake, out, rng)
    }

    /// Notification attributes currently effective for `server` at `path`.
    pub fn attributes(&self, server: ServerId, path: Path) -> Attributes {
        self.attributes.effective(server, path)
    }

    /// The earliest time [`Endpoint::poll`] needs to be called again.
    ///
    /// The minimum of the registration timers and any pending retransmission — an event
    /// loop that sleeps until this and no longer is correct and does not spin.
    pub fn wake_at(&self) -> Option<Millis> {
        self.registrations
            .iter()
            .flatten()
            .filter_map(|reg| reg.wake_at)
            .chain(self.retransmit.wake_at())
            .chain(self.client.observation_wake_at())
            .min()
    }

    /// Message IDs must not collide with an outstanding exchange, so a wrapped counter
    /// skips anything still in flight rather than reusing it.
    fn take_message_id(&mut self) -> u16 {
        for _ in 0..=u16::MAX {
            let id = self.next_id;
            self.next_id = self.next_id.wrapping_add(1);
            let notification_pending = self
                .notifications
                .iter()
                .flatten()
                .any(|notification| notification.id == id);
            if id != 0 && self.by_message_id(id).is_none() && !notification_pending {
                return id;
            }
        }
        self.next_id
    }

    fn find(&self, server: ServerId) -> Option<&Registration> {
        self.registrations
            .iter()
            .flatten()
            .find(|reg| reg.server == server)
    }

    fn find_mut(&mut self, server: ServerId) -> Option<&mut Registration> {
        self.registrations
            .iter_mut()
            .flatten()
            .find(|reg| reg.server == server)
    }

    fn by_message_id(&self, id: u16) -> Option<&Registration> {
        self.registrations
            .iter()
            .flatten()
            .find(|reg| reg.in_flight.is_some_and(|(mid, _)| mid == id))
    }

    fn in_flight_action(&self, server: ServerId, id: u16) -> Option<Action> {
        self.find(server).and_then(|reg| reg.action_for(id))
    }

    fn set_in_flight(&mut self, server: ServerId, id: u16, action: Action) {
        if let Some(reg) = self.find_mut(server) {
            reg.in_flight = Some((id, action));
        }
    }

    fn clear_in_flight(&mut self, server: ServerId) {
        if let Some(id) = self.find_mut(server).and_then(Registration::take_in_flight) {
            self.retransmit.ack(id);
        }
    }

    fn mark_object_list_dirty(&mut self) {
        for registration in self.registrations.iter_mut().flatten() {
            if matches!(
                self.client.state(registration.server),
                Some(State::Registered | State::Updating)
            ) {
                registration.object_list_dirty = true;
            }
        }
    }

    fn mark_queue_activity(&mut self, now: Millis, server: ServerId) {
        if !self.client.policy().queue_mode {
            return;
        }
        if let Some(registration) = self.find_mut(server) {
            registration.stay_awake_from(now);
        }
    }

    fn select_future_binding(&self, server: ServerId) -> Result<Binding, Error> {
        let mut server_bindings = match self.read_server_resource(server, 7) {
            Some(ResourceValue::Str(value)) => BindingSet::parse(value)?,
            None => BindingSet::UDP,
            Some(_) => return Err(Error::TypeMismatch),
        };
        // Servers are required to support UDP even if their Binding resource omits U.
        server_bindings.insert(Binding::Udp);

        let client_bindings = match self
            .client
            .object(3)
            .and_then(|object| object.instance_at(0).map(|instance| (object, instance)))
            .and_then(|(object, instance)| {
                object.read(Path::from_ids(&[3, instance, 16]).ok()?).ok()
            }) {
            Some(ResourceValue::Str(value)) => BindingSet::parse(value)?,
            None => BindingSet::UDP,
            Some(_) => return Err(Error::TypeMismatch),
        };
        let preferred = match self.read_server_resource(server, 22) {
            Some(ResourceValue::Str(value)) if value.len() == 1 => {
                Binding::from_byte(value.as_bytes()[0])
            }
            None => None,
            Some(ResourceValue::Str(_)) => return Err(Error::Malformed),
            Some(_) => return Err(Error::TypeMismatch),
        };
        let apn_pdn_type = match self.read_server_resource(server, 10) {
            Some(ResourceValue::ObjLink {
                object: 11,
                instance,
            }) => self
                .client
                .object(11)
                .and_then(|object| object.read(Path::from_ids(&[11, instance, 24]).ok()?).ok())
                .and_then(|value| match value {
                    ResourceValue::Int(value) => u8::try_from(value).ok(),
                    ResourceValue::Uint(value) => u8::try_from(value).ok(),
                    _ => None,
                }),
            _ => None,
        };
        select_binding(
            server_bindings,
            client_bindings,
            self.supported_bindings,
            preferred,
            apn_pdn_type,
        )
    }

    fn override_is_supported(&self, server: ServerId, binding: Binding) -> Result<bool, Error> {
        let mut server_bindings = match self.read_server_resource(server, 7) {
            Some(ResourceValue::Str(value)) => BindingSet::parse(value)?,
            None => BindingSet::UDP,
            Some(_) => return Err(Error::TypeMismatch),
        };
        server_bindings.insert(Binding::Udp);
        let client_bindings = match self
            .client
            .object(3)
            .and_then(|object| object.instance_at(0).map(|instance| (object, instance)))
            .and_then(|(object, instance)| {
                object.read(Path::from_ids(&[3, instance, 16]).ok()?).ok()
            }) {
            Some(ResourceValue::Str(value)) => BindingSet::parse(value)?,
            None => BindingSet::UDP,
            Some(_) => return Err(Error::TypeMismatch),
        };
        Ok(server_bindings.contains(binding)
            && client_bindings.contains(binding)
            && self.supported_bindings.contains(binding))
    }

    fn read_server_resource(&self, server: ServerId, resource: u16) -> Option<ResourceValue<'_>> {
        let object = self.client.object(1)?;
        for instance in instance_ids(object) {
            let short_id = object.read(Path::from_ids(&[1, instance, 0]).ok()?).ok();
            let matches = match short_id {
                Some(ResourceValue::Int(value)) => value == server.get() as i64,
                Some(ResourceValue::Uint(value)) => value == server.get() as u64,
                _ => false,
            };
            if matches {
                return object
                    .read(Path::from_ids(&[1, instance, resource]).ok()?)
                    .ok();
            }
        }
        None
    }

    fn set_location(&mut self, server: ServerId, location: Location) {
        if let Some(reg) = self.find_mut(server) {
            reg.location = location;
        }
    }
}

#[cfg(feature = "cbor")]
fn fetch_selects(payload: &[u8], prefix: &str, candidate: Path) -> Result<bool, Error> {
    let mut decoder = SenmlFetchDecoder::new_prefixed(payload, prefix)?;
    while let Some(record) = decoder.next_record()? {
        if record.path.contains(&candidate) {
            return Ok(true);
        }
    }
    decoder.finish()?;
    Ok(false)
}

#[cfg(feature = "cbor")]
fn fetch_targets(payload: &[u8], prefix: &str, instance: Path) -> Result<bool, Error> {
    let mut decoder = SenmlFetchDecoder::new_prefixed(payload, prefix)?;
    while let Some(record) = decoder.next_record()? {
        if record.path.contains(&instance) || instance.contains(&record.path) {
            return Ok(true);
        }
    }
    decoder.finish()?;
    Ok(false)
}

fn validate_alternate_path(path: &str) -> Result<(), Error> {
    if path.len() > MAX_ALTERNATE_PATH_LEN
        || !path.starts_with('/')
        || path.ends_with('/')
        || path == "/"
    {
        return Err(Error::Malformed);
    }
    for segment in path[1..].split('/') {
        if segment.is_empty()
            || segment.bytes().all(|byte| byte.is_ascii_digit())
            || !segment.bytes().all(|byte| {
                byte.is_ascii_alphanumeric()
                    || matches!(
                        byte,
                        b'-' | b'.'
                            | b'_'
                            | b'~'
                            | b'!'
                            | b'$'
                            | b'&'
                            | b'\''
                            | b'('
                            | b')'
                            | b'*'
                            | b'+'
                            | b','
                            | b';'
                            | b'='
                            | b':'
                            | b'@'
                    )
            })
        {
            return Err(Error::Malformed);
        }
    }
    Ok(())
}

/// Visit the readable records selected by an object-, instance-, resource-, or
/// resource-instance path. Two passes let SenML state its array length without collecting
/// borrowed values into a hidden buffer.
#[cfg(any(feature = "cbor", feature = "json"))]
fn visit_readable(
    object: &dyn Object,
    target: Path,
    best_effort: bool,
    mut visit: impl FnMut(Path, ResourceValue<'_>) -> Result<(), Error>,
) -> Result<(), Error> {
    for instance in instance_ids(object) {
        if target.instance().is_some_and(|wanted| wanted != instance) {
            continue;
        }
        for definition in object.resources() {
            if target
                .resource()
                .is_some_and(|wanted| wanted != definition.id)
                || !definition.access.read
            {
                continue;
            }
            let resource = Path::from_ids(&[object.id(), instance, definition.id])?;
            if definition.multiple {
                for resource_instance in resource_instance_ids(object, resource) {
                    if target
                        .resource_instance()
                        .is_some_and(|wanted| wanted != resource_instance)
                    {
                        continue;
                    }
                    let path = resource.child(resource_instance)?;
                    match object.read(path) {
                        Ok(value) => visit(path, value)?,
                        // An instance list and a subsequent read can race in an application.
                        // Omitting the vanished value is the only coherent snapshot available
                        // without forcing storage ownership into the core.
                        Err(Error::NotFound) => {}
                        Err(_) if best_effort => {}
                        Err(error) => return Err(error),
                    }
                }
            } else {
                match object.read(resource) {
                    Ok(value) => visit(resource, value)?,
                    // Optional resources may have a static definition but no current value.
                    Err(Error::NotFound) => {}
                    Err(_) if best_effort => {}
                    Err(error) => return Err(error),
                }
            }
        }
    }
    Ok(())
}
