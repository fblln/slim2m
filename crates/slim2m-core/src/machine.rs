//! Registration lifecycle and the sans-I/O client driver.
//!
//! The state machine here is a pure function of (state, input): it never touches a
//! socket, a clock or a buffer. That is what makes it testable without a network and
//! identical on the Pi and on an MCU. See ARCHITECTURE.md §3.
//!
//! Each LwM2M Server gets its own independent lifecycle ([`ServerState`]), because the
//! specification requires a client to register with several servers at once and those
//! registrations succeed, expire and retry separately.

use crate::{
    access::ServerId, exchange::EXCHANGE_LIFETIME_MS, model::Object, ContentFormat, Error, Millis,
    Path,
};

/// Where one server registration is in its lifecycle (Core 1.2.2 §6.2).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    /// Not started, or deliberately stopped.
    Stopped,
    /// Talking to a Bootstrap server to obtain credentials.
    Bootstrapping,
    /// Waiting for the bounded delay before another Bootstrap-Request.
    BootstrapRetrying,
    /// Register sent, awaiting the server's response.
    Registering,
    /// Registered; the update timer is running.
    Registered,
    /// Update sent, awaiting the server's response.
    Updating,
    /// Deregister sent, shutting down.
    Deregistering,
    /// Retries exhausted. Terminal until [`Input::Start`].
    Failed,
}

/// Things that happen *to* the client. Produced by the host layer from socket reads,
/// timer expiry and application calls.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Input {
    /// Begin, or restart after failure.
    Start,
    /// Shut down cleanly: deregister if registered.
    Stop,
    /// The deadline previously returned in [`Step::wake_at`] has passed.
    Timeout,
    /// A Queue Mode client woke and must announce availability with an Update.
    QueueAwake,
    /// Bootstrap completed and credentials are now stored.
    BootstrapFinished,
    /// An authorized Server executed `/1/x/9` to initiate network Bootstrap.
    BootstrapRequested,
    /// Bootstrap failed.
    BootstrapFailed,
    /// Server answered 2.01 Created to our Register.
    RegisterAccepted {
        /// Lifetime the server assigned, in seconds. May differ from what we asked.
        lifetime_s: u32,
    },
    /// Server rejected the Register.
    RegisterRejected,
    /// Server rejected the lowest supported LwM2M version.
    RegisterVersionMismatch,
    /// Server answered 2.04 Changed to our Update.
    UpdateAccepted,
    /// Server rejected the Update — per spec this means re-register, not retry.
    UpdateRejected,
    /// Transport went away (DTLS session lost, interface down).
    TransportLost,
    /// Deregister acknowledged.
    Deregistered,
}

/// What the core wants the host layer to do next, for one server.
///
/// The variants are deliberately verbs, not bytes, so the encoding layer can be replaced
/// without touching the state machine.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Action {
    /// Nothing to do; just honour `wake_at`.
    Nothing,
    /// Open a session to the Bootstrap server and run the bootstrap sequence.
    StartBootstrap,
    /// Send a Register.
    SendRegister,
    /// Send an Update.
    SendUpdate,
    /// Send a Deregister.
    SendDeregister,
    /// Registration succeeded — the application may start reporting.
    ReportRegistered,
    /// Give up. Retries are exhausted.
    ReportFailed,
}

/// The result of driving one server: what to do, and when to come back.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Step {
    /// Work for the host layer.
    pub action: Action,
    /// Absolute time at which to call [`Client::handle`] with [`Input::Timeout`] for this
    /// server. `None` means no timer is pending.
    pub wake_at: Option<Millis>,
}

impl Step {
    const fn idle() -> Step {
        Step {
            action: Action::Nothing,
            wake_at: None,
        }
    }
}

/// Retry and timing policy for the **registration** lifecycle.
///
/// Knobs rather than constants: the spec leaves the retry sequence configurable, and real
/// deployments tune it against network behaviour and battery budget — a schedule that
/// looks fine on Wi-Fi is wrong on NB-IoT.
///
/// # Not CoAP retransmission
///
/// These timers are a **different layer** from CoAP's, and conflating the two produces a
/// client that abandons its server after two seconds. CoAP retransmits an individual
/// message; this governs how long to keep re-attempting *registration* after the message
/// layer has already given up.
///
/// The Transport TS does not override RFC 7252 for the UDP binding, so CoAP's own defaults
/// apply there — `ACK_TIMEOUT` 2 s, `MAX_RETRANSMIT` 4, `EXCHANGE_LIFETIME` 247 s — and
/// belong to whichever CoAP implementation the host layer uses, not here. (The one place
/// the specification *does* override them is the LoRaWAN binding: `ACK_TIMEOUT` 300 s,
/// `MAX_RETRANSMIT` 4, Transport Appendix C.)
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Policy {
    /// Lifetime to request, in seconds.
    pub lifetime_s: u32,
    /// First retry delay after a failed Register — after CoAP has exhausted its own
    /// retransmissions, not instead of them.
    pub initial_backoff_ms: Millis,
    /// Ceiling for the doubling backoff.
    pub max_backoff_ms: Millis,
    /// Register attempts before entering [`State::Failed`].
    pub max_attempts: u8,
    /// Whether credentials already exist. `false` means bootstrap first.
    pub have_credentials: bool,
    /// Whether a distinct LwM2M Bootstrap-Server Account is pre-provisioned.
    ///
    /// This is deliberately separate from `have_credentials`: a Bootstrap-Server
    /// Account has no Short Server ID and must never be treated as a regular server.
    pub have_bootstrap_server_account: bool,
    /// Advertise Queue Mode at registration.
    ///
    /// Transport §6.5: the server MUST support Queue Mode, the client SHOULD. Worth having
    /// on for anything battery-powered — the client tells the server it may be unreachable
    /// for long stretches, and signals wakefulness with a registration update.
    pub queue_mode: bool,
}

impl Default for Policy {
    fn default() -> Policy {
        Policy {
            lifetime_s: 300,
            initial_backoff_ms: 60_000,
            max_backoff_ms: 3_600_000,
            max_attempts: 5,
            have_credentials: true,
            have_bootstrap_server_account: false,
            queue_mode: false,
        }
    }
}

/// One server's independent registration state.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ServerState {
    /// Short Server ID this state belongs to.
    pub id: ServerId,
    /// Lifecycle position.
    pub state: State,
    attempts: u8,
    bootstrap_attempts: u8,
    backoff_ms: Millis,
    lifetime_s: u32,
}

impl ServerState {
    fn new(id: ServerId, policy: &Policy) -> ServerState {
        ServerState {
            id,
            state: State::Stopped,
            attempts: 0,
            bootstrap_attempts: 0,
            backoff_ms: policy.initial_backoff_ms,
            lifetime_s: policy.lifetime_s,
        }
    }

    /// Lifetime in effect — the server's value once registered.
    pub fn lifetime_s(&self) -> u32 {
        self.lifetime_s
    }

    /// Update at half the lifetime: simple, and it tolerates losing one Update without
    /// the registration expiring.
    fn update_interval_ms(&self) -> Millis {
        (self.lifetime_s as Millis).saturating_mul(1000) / 2
    }
}

/// One active observation (Core 1.2.2 §5.5, RFC 7641).
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Observation {
    /// The server that established this observation. Notifications go only to it, and it
    /// is dropped when that server's registration is lost.
    pub server: ServerId,
    /// Observed path — may be object, instance or resource depth.
    pub path: Path,
    /// Representation selected when the observation was established.
    pub format: ContentFormat,
    pub(crate) composite: bool,
    token: [u8; 8],
    token_len: u8,
    pub(crate) last_sent_at: Option<Millis>,
    pub(crate) last_sample: Option<f64>,
    pub(crate) last_sent_value: Option<f64>,
    pub(crate) due_at: Option<Millis>,
}

impl Observation {
    /// The CoAP token for this observation.
    pub fn token(&self) -> &[u8] {
        &self.token[..self.token_len as usize]
    }
}

/// The LwM2M client.
///
/// Owns no buffers: encoding and decoding happen against slices the caller provides, so
/// all RAM is accounted for at the application level rather than hidden inside a context
/// struct. Contrast the usual approach in this field — buffers inside the library, sized by
/// a config header or an allocator hook — where the RAM is real but invisible to the caller.
///
/// Capacities are const generics rather than compile-time `#define`s, so two clients with
/// different limits can coexist and the limit appears in the type.
///
/// Two lifetimes, not one: `'a` borrows the registry slice, `'o` the objects inside it.
/// Collapsing them into `&'a mut [&'a mut dyn Object]` compiles only when the caller
/// happens to declare its objects in an order that lets the two regions unify — `&mut T`
/// is invariant in `T`, so the element lifetime cannot be shortened to match.
pub struct Client<'a, 'o: 'a, const MAX_SERVERS: usize = 1, const MAX_OBSERVATIONS: usize = 8> {
    objects: &'a mut [&'o mut dyn Object],
    policy: Policy,
    servers: [Option<ServerState>; MAX_SERVERS],
    observations: [Option<Observation>; MAX_OBSERVATIONS],
}

impl<'a, 'o: 'a, const MAX_SERVERS: usize, const MAX_OBSERVATIONS: usize>
    Client<'a, 'o, MAX_SERVERS, MAX_OBSERVATIONS>
{
    /// Create a client over a registry of objects, with no servers configured yet.
    pub fn new(objects: &'a mut [&'o mut dyn Object], policy: Policy) -> Self {
        Client {
            objects,
            policy,
            servers: [None; MAX_SERVERS],
            observations: [None; MAX_OBSERVATIONS],
        }
    }

    /// Configure an LwM2M Server. Idempotent: re-adding a known ID is a no-op, so replaying
    /// a bootstrap write cannot duplicate a server.
    pub fn add_server(&mut self, id: ServerId) -> Result<(), Error> {
        if self.slot(id).is_some() {
            return Ok(());
        }
        let state = ServerState::new(id, &self.policy);
        let slot = self
            .servers
            .iter_mut()
            .find(|s| s.is_none())
            .ok_or(Error::CapacityExceeded)?;
        *slot = Some(state);
        Ok(())
    }

    /// Forget a server and everything it established.
    pub fn remove_server(&mut self, id: ServerId) -> bool {
        match self.slot(id) {
            Some(i) => {
                self.servers[i] = None;
                self.clear_observations(id);
                true
            }
            None => false,
        }
    }

    /// Configured server IDs.
    pub fn servers(&self) -> impl Iterator<Item = ServerId> + '_ {
        self.servers.iter().flatten().map(|s| s.id)
    }

    /// Lifecycle state of one server, or `None` if it is not configured.
    pub fn state(&self, server: ServerId) -> Option<State> {
        self.slot(server).map(|i| self.servers[i].unwrap().state)
    }

    /// Lifetime in effect for one server.
    pub fn lifetime_s(&self, server: ServerId) -> Option<u32> {
        self.slot(server)
            .map(|i| self.servers[i].unwrap().lifetime_s)
    }

    /// Set the lifetime requested from one server.
    ///
    /// Server Object instances carry independent lifetimes, so a multi-server client
    /// cannot use one global value. A zero lifetime is rejected because it would make the
    /// Update timer fire continuously.
    pub fn set_lifetime(&mut self, server: ServerId, lifetime_s: u32) -> Result<(), Error> {
        if lifetime_s == 0 {
            return Err(Error::Malformed);
        }
        let index = self.slot(server).ok_or(Error::NotFound)?;
        let state = self.servers[index].as_mut().ok_or(Error::NotFound)?;
        state.lifetime_s = lifetime_s;
        Ok(())
    }

    fn slot(&self, server: ServerId) -> Option<usize> {
        self.servers
            .iter()
            .position(|s| matches!(s, Some(x) if x.id == server))
    }

    /// The retry and timing policy this client was built with.
    pub fn policy(&self) -> Policy {
        self.policy
    }

    /// Every object in the data model, in registry order.
    ///
    /// Needed to generate the Register payload's object list from what the client
    /// actually has, rather than from a configured list that goes stale on Create.
    pub fn objects(&self) -> impl Iterator<Item = &(dyn Object + 'o)> + '_ {
        self.objects.iter().map(|object| &**object)
    }

    /// Number of Objects in the live registry.
    pub fn object_count(&self) -> usize {
        self.objects.len()
    }

    /// Mutably borrow the Object at one registry index.
    ///
    /// Bootstrap delete-all uses indices because it must visit every registered Object,
    /// including private-range application Objects whose IDs the protocol cannot predict.
    pub fn object_at_mut(&mut self, index: usize) -> Option<&mut (dyn Object + 'o)> {
        self.objects.get_mut(index).map(|object| &mut **object)
    }

    /// Borrow the object with the given ID.
    pub fn object(&self, id: u16) -> Option<&dyn Object> {
        self.objects.iter().find(|o| o.id() == id).map(|o| &**o)
    }

    /// Mutably borrow the object with the given ID.
    pub fn object_mut(&mut self, id: u16) -> Option<&mut (dyn Object + 'o)> {
        self.objects
            .iter_mut()
            .find(|o| o.id() == id)
            .map(|o| &mut **o)
    }

    /// Drive one server's state machine.
    ///
    /// `now` is used only to compute absolute wake-up deadlines; the transition itself
    /// depends on nothing but state and input. An input for an unconfigured server is
    /// ignored rather than an error — it is a late response from a server we just removed.
    pub fn handle(&mut self, now: Millis, server: ServerId, input: Input) -> Step {
        let Some(i) = self.slot(server) else {
            return Step::idle();
        };
        // Copy out, mutate, write back: keeps the borrow checker out of the way while the
        // transition also touches `self.observations`.
        let mut s = match self.servers[i] {
            Some(s) => s,
            None => return Step::idle(),
        };
        let step = self.transition(now, &mut s, input);
        self.servers[i] = Some(s);
        step
    }

    fn transition(&mut self, now: Millis, s: &mut ServerState, input: Input) -> Step {
        use Input as I;
        use State as S;

        match (s.state, input) {
            // ---- starting up -------------------------------------------------
            (S::Stopped | S::Failed, I::Start) => {
                s.attempts = 0;
                s.bootstrap_attempts = 0;
                s.backoff_ms = self.policy.initial_backoff_ms;
                if self.policy.have_credentials {
                    enter_registering(now, s)
                } else if self.policy.have_bootstrap_server_account {
                    start_bootstrap(now, s)
                } else {
                    self.fail(s)
                }
            }

            // ---- bootstrap ---------------------------------------------------
            (S::Bootstrapping, I::BootstrapFinished) => {
                self.policy.have_credentials = true;
                s.bootstrap_attempts = 0;
                enter_registering(now, s)
            }
            (S::Bootstrapping, I::BootstrapFailed | I::Timeout | I::TransportLost) => {
                self.after_bootstrap_failure(now, s)
            }
            (S::BootstrapRetrying, I::Timeout) => start_bootstrap(now, s),
            (S::Registered | S::Updating, I::BootstrapRequested)
                if self.policy.have_bootstrap_server_account =>
            {
                s.bootstrap_attempts = 0;
                s.backoff_ms = self.policy.initial_backoff_ms;
                self.clear_observations(s.id);
                start_bootstrap(now, s)
            }

            // ---- registration ------------------------------------------------
            (S::Registering, I::RegisterAccepted { lifetime_s }) => {
                s.state = S::Registered;
                s.attempts = 0;
                s.backoff_ms = self.policy.initial_backoff_ms;
                // A server may assign 0; treat that as "use ours" rather than scheduling
                // an update immediately and spinning.
                s.lifetime_s = if lifetime_s == 0 {
                    self.policy.lifetime_s
                } else {
                    lifetime_s
                };
                Step {
                    action: Action::ReportRegistered,
                    wake_at: Some(now + s.update_interval_ms()),
                }
            }
            (S::Registering, I::RegisterRejected | I::Timeout | I::TransportLost) => {
                self.retry_register(now, s)
            }
            (S::Registering, I::RegisterVersionMismatch) => self.fail(s),

            // ---- steady state ------------------------------------------------
            (S::Registered, I::Timeout) => {
                s.state = S::Updating;
                Step {
                    action: Action::SendUpdate,
                    wake_at: Some(now + s.backoff_ms),
                }
            }
            (S::Registered, I::QueueAwake) => {
                s.state = S::Updating;
                Step {
                    action: Action::SendUpdate,
                    wake_at: Some(now + s.backoff_ms),
                }
            }
            (S::Registered, I::TransportLost) => self.retry_register(now, s),

            (S::Updating, I::UpdateAccepted) => {
                s.state = S::Registered;
                Step {
                    action: Action::Nothing,
                    wake_at: Some(now + s.update_interval_ms()),
                }
            }
            // Core 1.2.2 §5.3.2: a rejected Update means the server lost our registration,
            // so re-register rather than retrying the Update — and it has forgotten our
            // observations too.
            (S::Updating, I::UpdateRejected) => {
                self.clear_observations(s.id);
                enter_registering(now, s)
            }
            (S::Updating, I::Timeout | I::TransportLost) => self.retry_register(now, s),

            // ---- shutdown ----------------------------------------------------
            (S::Registered | S::Updating, I::Stop) => {
                s.state = S::Deregistering;
                Step {
                    action: Action::SendDeregister,
                    wake_at: Some(now + s.backoff_ms),
                }
            }
            (S::Deregistering, I::Deregistered | I::Timeout | I::TransportLost) => {
                s.state = S::Stopped;
                self.clear_observations(s.id);
                Step::idle()
            }
            (_, I::Stop) => {
                s.state = S::Stopped;
                self.clear_observations(s.id);
                Step::idle()
            }

            // Anything else is a message arriving in a state that does not expect it.
            // Ignoring is correct: UDP duplicates and late responses are normal, and the
            // pending timer still governs progress.
            _ => Step::idle(),
        }
    }

    fn retry_register(&mut self, now: Millis, s: &mut ServerState) -> Step {
        s.attempts = s.attempts.saturating_add(1);
        if s.attempts >= self.policy.max_attempts {
            if self.policy.have_bootstrap_server_account {
                s.bootstrap_attempts = 0;
                s.backoff_ms = self.policy.initial_backoff_ms;
                return start_bootstrap(now, s);
            }
            return self.fail(s);
        }
        let wake = now + s.backoff_ms;
        s.backoff_ms = (s.backoff_ms.saturating_mul(2)).min(self.policy.max_backoff_ms);
        s.state = State::Registering;
        Step {
            action: Action::SendRegister,
            wake_at: Some(wake),
        }
    }

    fn fail(&mut self, s: &mut ServerState) -> Step {
        s.state = State::Failed;
        self.clear_observations(s.id);
        Step {
            action: Action::ReportFailed,
            wake_at: None,
        }
    }

    fn after_bootstrap_failure(&mut self, now: Millis, s: &mut ServerState) -> Step {
        if self.policy.have_credentials {
            s.attempts = 0;
            s.backoff_ms = self.policy.initial_backoff_ms;
            return enter_registering(now, s);
        }
        if s.bootstrap_attempts >= self.policy.max_attempts {
            return self.fail(s);
        }
        let wake_at = now.saturating_add(s.backoff_ms);
        s.backoff_ms = s
            .backoff_ms
            .saturating_mul(2)
            .min(self.policy.max_backoff_ms);
        s.state = State::BootstrapRetrying;
        Step {
            action: Action::Nothing,
            wake_at: Some(wake_at),
        }
    }

    // ---- observations ----------------------------------------------------

    /// Register an observation for `server`. `token` must be 0..=8 bytes (CoAP limit).
    ///
    /// Re-observing the same path *for the same server* replaces the existing entry, which
    /// is what a server re-issuing Observe expects. Two servers may observe the same path
    /// independently.
    pub fn observe(&mut self, server: ServerId, path: Path, token: &[u8]) -> Result<(), Error> {
        self.observe_with_format(server, path, token, ContentFormat::PlainText)
    }

    /// Register an observation and remember its negotiated representation.
    pub fn observe_with_format(
        &mut self,
        server: ServerId,
        path: Path,
        token: &[u8],
        format: ContentFormat,
    ) -> Result<(), Error> {
        if token.len() > 8 {
            return Err(Error::Malformed);
        }
        if self.slot(server).is_none() {
            return Err(Error::NotFound);
        }
        let mut stored = [0u8; 8];
        stored[..token.len()].copy_from_slice(token);
        let entry = Observation {
            server,
            path,
            format,
            composite: false,
            token: stored,
            token_len: token.len() as u8,
            last_sent_at: None,
            last_sample: None,
            last_sent_value: None,
            due_at: None,
        };

        if let Some(slot) = self
            .observations
            .iter_mut()
            .find(|s| matches!(s, Some(o) if !o.composite && o.path == path && o.server == server))
        {
            *slot = Some(entry);
            return Ok(());
        }
        let slot = self
            .observations
            .iter_mut()
            .find(|s| s.is_none())
            .ok_or(Error::CapacityExceeded)?;
        *slot = Some(entry);
        Ok(())
    }

    /// Cancel the observation with this token. Returns whether one was removed.
    pub fn cancel_observe(&mut self, token: &[u8]) -> bool {
        self.cancel_observe_matching(None, token)
    }

    /// Cancel one server's observation with this token.
    pub fn cancel_observe_for(&mut self, server: ServerId, token: &[u8]) -> bool {
        self.cancel_observe_matching(Some(server), token)
    }

    fn cancel_observe_matching(&mut self, server: Option<ServerId>, token: &[u8]) -> bool {
        for slot in self.observations.iter_mut() {
            if matches!(slot, Some(o) if !o.composite && o.token() == token && server.is_none_or(|id| o.server == id))
            {
                *slot = None;
                return true;
            }
        }
        false
    }

    /// Atomically register one composite observation using one table slot per selector.
    pub fn observe_composite(
        &mut self,
        server: ServerId,
        paths: &[Path],
        token: &[u8],
        format: ContentFormat,
    ) -> Result<(), Error> {
        if paths.is_empty()
            || token.len() > 8
            || self.slot(server).is_none()
            || paths
                .iter()
                .enumerate()
                .any(|(index, path)| paths[..index].contains(path))
        {
            return Err(Error::Malformed);
        }
        let existing = self
            .observations
            .iter()
            .flatten()
            .filter(|observation| {
                observation.composite
                    && observation.server == server
                    && observation.token() == token
            })
            .count();
        let available = self
            .observations
            .iter()
            .filter(|entry| entry.is_none())
            .count()
            + existing;
        if paths.len() > available {
            return Err(Error::CapacityExceeded);
        }
        self.cancel_composite_by_token(server, token);
        let mut stored = [0; 8];
        stored[..token.len()].copy_from_slice(token);
        for path in paths {
            let slot = self
                .observations
                .iter_mut()
                .find(|entry| entry.is_none())
                .ok_or(Error::CapacityExceeded)?;
            *slot = Some(Observation {
                server,
                path: *path,
                format,
                composite: true,
                token: stored,
                token_len: token.len() as u8,
                last_sent_at: None,
                last_sample: None,
                last_sent_value: None,
                due_at: None,
            });
        }
        Ok(())
    }

    /// Cancel a composite only when its token and exact selector set match.
    pub fn cancel_observe_composite(
        &mut self,
        server: ServerId,
        token: &[u8],
        paths: &[Path],
    ) -> bool {
        let selected = self.observations.iter().flatten().filter(|observation| {
            observation.composite && observation.server == server && observation.token() == token
        });
        let count = selected.clone().count();
        if count != paths.len()
            || !selected
                .clone()
                .all(|observation| paths.contains(&observation.path))
        {
            return false;
        }
        self.cancel_composite_by_token(server, token);
        true
    }

    pub(crate) fn cancel_composite_by_token(&mut self, server: ServerId, token: &[u8]) -> bool {
        let mut removed = false;
        for slot in &mut self.observations {
            if matches!(slot, Some(observation) if observation.composite && observation.server == server && observation.token() == token)
            {
                *slot = None;
                removed = true;
            }
        }
        removed
    }

    fn clear_observations(&mut self, server: ServerId) {
        for slot in self.observations.iter_mut() {
            if matches!(slot, Some(o) if o.server == server) {
                *slot = None;
            }
        }
    }

    /// Drop observations at or below a deleted object instance.
    pub(crate) fn forget_observations_below(&mut self, path: Path) {
        for slot in self.observations.iter_mut() {
            if matches!(slot, Some(observation) if path.contains(&observation.path)) {
                *slot = None;
            }
        }
    }

    /// Observations affected by a change at `changed`.
    ///
    /// An observation on `/3` must fire when `/3/0/1` changes, so this matches by
    /// containment in both directions: the observed path may be an ancestor of the change,
    /// or the change may be an ancestor of the observed path.
    pub fn observers_of(&self, changed: Path) -> impl Iterator<Item = &Observation> + '_ {
        let observations = &self.observations;
        observations
            .iter()
            .enumerate()
            .filter_map(move |(index, entry)| {
                let observation = entry.as_ref()?;
                if !(observation.path.contains(&changed) || changed.contains(&observation.path)) {
                    return None;
                }
                let duplicate_group = observation.composite
                    && observations[..index].iter().flatten().any(|earlier| {
                        earlier.composite
                            && earlier.server == observation.server
                            && earlier.token() == observation.token()
                            && (earlier.path.contains(&changed) || changed.contains(&earlier.path))
                    });
                (!duplicate_group).then_some(observation)
            })
    }

    /// Mutably find one observation by server and token.
    pub(crate) fn observation_mut(
        &mut self,
        server: ServerId,
        token: &[u8],
    ) -> Option<&mut Observation> {
        self.observations
            .iter_mut()
            .flatten()
            .find(|observation| observation.server == server && observation.token() == token)
    }

    pub(crate) fn observation_path_mut(
        &mut self,
        server: ServerId,
        token: &[u8],
        path: Path,
    ) -> Option<&mut Observation> {
        self.observations.iter_mut().flatten().find(|observation| {
            observation.server == server && observation.token() == token && observation.path == path
        })
    }

    pub(crate) fn composite_path_at(
        &self,
        server: ServerId,
        token: &[u8],
        index: usize,
    ) -> Option<Path> {
        self.observations
            .iter()
            .flatten()
            .filter(|observation| {
                observation.composite
                    && observation.server == server
                    && observation.token() == token
            })
            .nth(index)
            .map(|observation| observation.path)
    }

    #[cfg(feature = "cbor")]
    pub(crate) fn composite_selects(&self, server: ServerId, token: &[u8], path: Path) -> bool {
        self.observations.iter().flatten().any(|observation| {
            observation.composite
                && observation.server == server
                && observation.token() == token
                && observation.path.contains(&path)
        })
    }

    /// Observations whose pmin deferral or pmax ceiling is due.
    pub(crate) fn due_observation(&self, now: Millis) -> Option<Observation> {
        self.observations
            .iter()
            .enumerate()
            .filter_map(|(index, entry)| {
                let observation = entry.as_ref()?;
                let duplicate_group = observation.composite
                    && self.observations[..index].iter().flatten().any(|earlier| {
                        earlier.composite
                            && earlier.server == observation.server
                            && earlier.token() == observation.token()
                            && earlier.due_at.is_some_and(|due| due <= now)
                    });
                (!duplicate_group).then_some(observation)
            })
            .find(|observation| observation.due_at.is_some_and(|due| due <= now))
            .copied()
    }

    /// Earliest pending reporting deadline.
    pub(crate) fn observation_wake_at(&self) -> Option<Millis> {
        self.observations
            .iter()
            .flatten()
            .filter_map(|observation| observation.due_at)
            .min()
    }

    /// Number of active observations across all servers.
    pub fn observation_count(&self) -> usize {
        self.observations.iter().flatten().count()
    }

    /// Number of active observations held by one server.
    pub fn observation_count_for(&self, server: ServerId) -> usize {
        self.observations
            .iter()
            .flatten()
            .filter(|o| o.server == server)
            .count()
    }
}

/// Free function rather than a method so it can be called from `transition` without a
/// second mutable borrow of `self`.
fn start_bootstrap(now: Millis, s: &mut ServerState) -> Step {
    s.bootstrap_attempts = s.bootstrap_attempts.saturating_add(1);
    s.state = State::Bootstrapping;
    Step {
        action: Action::StartBootstrap,
        wake_at: Some(now.saturating_add(EXCHANGE_LIFETIME_MS)),
    }
}

fn enter_registering(now: Millis, s: &mut ServerState) -> Step {
    s.state = State::Registering;
    Step {
        action: Action::SendRegister,
        wake_at: Some(now + s.backoff_ms),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Access, DataType, ResourceDef, ResourceValue};

    struct Dummy;
    impl Object for Dummy {
        fn id(&self) -> u16 {
            3
        }
        fn instances(&self) -> &[u16] {
            &[0]
        }
        fn resources(&self) -> &[ResourceDef] {
            &[ResourceDef {
                id: 0,
                access: Access::R,
                multiple: false,
                ty: DataType::Integer,
            }]
        }
        fn read(&self, _path: Path) -> Result<ResourceValue<'_>, Error> {
            Ok(ResourceValue::Int(0))
        }
    }

    fn sid(n: u16) -> ServerId {
        ServerId::new(n).unwrap()
    }

    fn p(s: &str) -> Path {
        Path::parse(s).unwrap()
    }

    /// One server, four observation slots.
    fn client<'a, 'o>(
        objects: &'a mut [&'o mut dyn Object],
        policy: Policy,
    ) -> Client<'a, 'o, 1, 4> {
        let mut c = Client::new(objects, policy);
        c.add_server(sid(1)).unwrap();
        c
    }

    /// Two servers, four observation slots.
    fn multi<'a, 'o>(objects: &'a mut [&'o mut dyn Object]) -> Client<'a, 'o, 2, 4> {
        let mut c = Client::new(objects, Policy::default());
        c.add_server(sid(1)).unwrap();
        c.add_server(sid(2)).unwrap();
        c
    }

    #[test]
    fn happy_path_registers_and_schedules_update() {
        let mut d = Dummy;
        let mut objs: [&mut dyn Object; 1] = [&mut d];
        let mut c = client(&mut objs, Policy::default());

        let step = c.handle(0, sid(1), Input::Start);
        assert_eq!(step.action, Action::SendRegister);
        assert_eq!(c.state(sid(1)), Some(State::Registering));

        let step = c.handle(100, sid(1), Input::RegisterAccepted { lifetime_s: 120 });
        assert_eq!(step.action, Action::ReportRegistered);
        assert_eq!(c.state(sid(1)), Some(State::Registered));
        assert_eq!(c.lifetime_s(sid(1)), Some(120));
        assert_eq!(step.wake_at, Some(100 + 60_000));

        let step = c.handle(60_100, sid(1), Input::Timeout);
        assert_eq!(step.action, Action::SendUpdate);
        assert_eq!(c.state(sid(1)), Some(State::Updating));

        let step = c.handle(60_200, sid(1), Input::UpdateAccepted);
        assert_eq!(step.action, Action::Nothing);
        assert_eq!(c.state(sid(1)), Some(State::Registered));
        assert_eq!(step.wake_at, Some(60_200 + 60_000));
    }

    #[test]
    fn bootstraps_when_credentials_are_missing() {
        let mut d = Dummy;
        let mut objs: [&mut dyn Object; 1] = [&mut d];
        let policy = Policy {
            have_credentials: false,
            have_bootstrap_server_account: true,
            ..Policy::default()
        };
        let mut c = client(&mut objs, policy);

        assert_eq!(
            c.handle(0, sid(1), Input::Start).action,
            Action::StartBootstrap
        );
        assert_eq!(c.state(sid(1)), Some(State::Bootstrapping));
        assert_eq!(
            c.handle(10, sid(1), Input::BootstrapFinished).action,
            Action::SendRegister
        );
        assert_eq!(c.state(sid(1)), Some(State::Registering));
    }

    #[test]
    fn registration_exhaustion_uses_bootstrap_account_when_available() {
        let mut d = Dummy;
        let mut objs: [&mut dyn Object; 1] = [&mut d];
        let mut c = client(
            &mut objs,
            Policy {
                max_attempts: 1,
                have_bootstrap_server_account: true,
                ..Policy::default()
            },
        );

        assert_eq!(
            c.handle(0, sid(1), Input::Start).action,
            Action::SendRegister
        );
        let step = c.handle(10, sid(1), Input::RegisterRejected);
        assert_eq!(step.action, Action::StartBootstrap);
        assert_eq!(
            step.wake_at,
            Some(10 + crate::exchange::EXCHANGE_LIFETIME_MS)
        );
        assert_eq!(c.state(sid(1)), Some(State::Bootstrapping));
    }

    #[test]
    fn failed_bootstrap_falls_back_to_existing_credentials() {
        let mut d = Dummy;
        let mut objs: [&mut dyn Object; 1] = [&mut d];
        let mut c = client(
            &mut objs,
            Policy {
                max_attempts: 1,
                have_credentials: true,
                have_bootstrap_server_account: true,
                ..Policy::default()
            },
        );

        assert_eq!(
            c.handle(0, sid(1), Input::Start).action,
            Action::SendRegister
        );
        assert_eq!(
            c.handle(1, sid(1), Input::RegisterRejected).action,
            Action::StartBootstrap
        );
        let fallback = c.handle(2, sid(1), Input::BootstrapFailed);
        assert_eq!(fallback.action, Action::SendRegister);
        assert_eq!(c.state(sid(1)), Some(State::Registering));
    }

    #[test]
    fn bootstrap_retries_use_bounded_exponential_backoff() {
        let mut d = Dummy;
        let mut objs: [&mut dyn Object; 1] = [&mut d];
        let mut c = client(
            &mut objs,
            Policy {
                initial_backoff_ms: 10,
                max_backoff_ms: 15,
                max_attempts: 3,
                have_credentials: false,
                have_bootstrap_server_account: true,
                ..Policy::default()
            },
        );

        assert_eq!(
            c.handle(0, sid(1), Input::Start).action,
            Action::StartBootstrap
        );
        let first_failure = c.handle(1, sid(1), Input::BootstrapFailed);
        assert_eq!(first_failure.action, Action::Nothing);
        assert_eq!(first_failure.wake_at, Some(11));
        assert_eq!(c.state(sid(1)), Some(State::BootstrapRetrying));
        assert_eq!(
            c.handle(11, sid(1), Input::Timeout).action,
            Action::StartBootstrap
        );

        let second_failure = c.handle(12, sid(1), Input::BootstrapFailed);
        assert_eq!(
            second_failure.wake_at,
            Some(27),
            "backoff is capped at 15 ms"
        );
        assert_eq!(
            c.handle(27, sid(1), Input::Timeout).action,
            Action::StartBootstrap
        );
        let final_failure = c.handle(28, sid(1), Input::BootstrapFailed);
        assert_eq!(final_failure.action, Action::ReportFailed);
        assert_eq!(final_failure.wake_at, None);
        assert_eq!(c.state(sid(1)), Some(State::Failed));
    }

    #[test]
    fn bootstrap_sequence_orders_factory_registration_client_and_server_initiation() {
        let mut d = Dummy;
        let mut objs: [&mut dyn Object; 1] = [&mut d];
        let mut c = client(
            &mut objs,
            Policy {
                max_attempts: 1,
                have_credentials: true,
                have_bootstrap_server_account: true,
                ..Policy::default()
            },
        );

        // §6.1.4 steps 1–2: a server trigger is ignored until the local bootstrap modes
        // have been tried. Factory information is represented by `have_credentials`.
        assert_eq!(
            c.handle(0, sid(1), Input::BootstrapRequested).action,
            Action::Nothing
        );
        // Step 3: valid factory Server instances are tried before network Bootstrap.
        assert_eq!(
            c.handle(1, sid(1), Input::Start).action,
            Action::SendRegister
        );
        // Step 4: only exhaustion of all configured registrations starts client Bootstrap.
        assert_eq!(
            c.handle(2, sid(1), Input::RegisterRejected).action,
            Action::StartBootstrap
        );
        // Restore the old account, register it, then step 5 permits a retained account's
        // authorized server trigger.
        assert_eq!(
            c.handle(3, sid(1), Input::BootstrapFailed).action,
            Action::SendRegister
        );
        c.handle(4, sid(1), Input::RegisterAccepted { lifetime_s: 300 });
        assert_eq!(
            c.handle(5, sid(1), Input::BootstrapRequested).action,
            Action::StartBootstrap
        );
    }

    #[test]
    fn missing_regular_and_bootstrap_accounts_fails_without_fake_request() {
        let mut d = Dummy;
        let mut objs: [&mut dyn Object; 1] = [&mut d];
        let mut c = client(
            &mut objs,
            Policy {
                have_credentials: false,
                ..Policy::default()
            },
        );

        let step = c.handle(0, sid(1), Input::Start);
        assert_eq!(step.action, Action::ReportFailed);
        assert_eq!(c.state(sid(1)), Some(State::Failed));
    }

    #[test]
    fn backoff_doubles_then_gives_up() {
        let mut d = Dummy;
        let mut objs: [&mut dyn Object; 1] = [&mut d];
        let policy = Policy {
            initial_backoff_ms: 1_000,
            max_backoff_ms: 4_000,
            max_attempts: 4,
            ..Policy::default()
        };
        let mut c = client(&mut objs, policy);

        c.handle(0, sid(1), Input::Start);
        assert_eq!(
            c.handle(0, sid(1), Input::RegisterRejected).wake_at,
            Some(1_000)
        );
        assert_eq!(
            c.handle(0, sid(1), Input::RegisterRejected).wake_at,
            Some(2_000)
        );
        assert_eq!(
            c.handle(0, sid(1), Input::RegisterRejected).wake_at,
            Some(4_000)
        );
        let step = c.handle(0, sid(1), Input::RegisterRejected);
        assert_eq!(step.action, Action::ReportFailed);
        assert_eq!(step.wake_at, None);
        assert_eq!(c.state(sid(1)), Some(State::Failed));

        // Start recovers from Failed and resets the backoff.
        assert_eq!(
            c.handle(9_000, sid(1), Input::Start).wake_at,
            Some(9_000 + 1_000)
        );
    }

    #[test]
    fn rejected_update_re_registers_and_drops_observations() {
        let mut d = Dummy;
        let mut objs: [&mut dyn Object; 1] = [&mut d];
        let mut c = client(&mut objs, Policy::default());

        c.handle(0, sid(1), Input::Start);
        c.handle(0, sid(1), Input::RegisterAccepted { lifetime_s: 100 });
        c.observe(sid(1), p("/3/0/0"), b"tok").unwrap();
        assert_eq!(c.observation_count(), 1);

        c.handle(1_000, sid(1), Input::Timeout);
        let step = c.handle(1_100, sid(1), Input::UpdateRejected);
        assert_eq!(step.action, Action::SendRegister);
        assert_eq!(c.state(sid(1)), Some(State::Registering));
        assert_eq!(c.observation_count(), 0, "server lost our registration");
    }

    #[test]
    fn zero_lifetime_from_server_does_not_spin() {
        let mut d = Dummy;
        let mut objs: [&mut dyn Object; 1] = [&mut d];
        let mut c = client(
            &mut objs,
            Policy {
                lifetime_s: 300,
                ..Policy::default()
            },
        );
        c.handle(0, sid(1), Input::Start);
        let step = c.handle(0, sid(1), Input::RegisterAccepted { lifetime_s: 0 });
        assert_eq!(c.lifetime_s(sid(1)), Some(300));
        assert_eq!(step.wake_at, Some(150_000));
    }

    #[test]
    fn unexpected_inputs_are_ignored() {
        let mut d = Dummy;
        let mut objs: [&mut dyn Object; 1] = [&mut d];
        let mut c = client(&mut objs, Policy::default());
        assert_eq!(c.handle(0, sid(1), Input::UpdateAccepted), Step::idle());
        assert_eq!(c.state(sid(1)), Some(State::Stopped));
    }

    #[test]
    fn input_for_an_unknown_server_is_ignored() {
        let mut d = Dummy;
        let mut objs: [&mut dyn Object; 1] = [&mut d];
        let mut c = client(&mut objs, Policy::default());
        // sid(2) was never added — a late response from a removed server.
        assert_eq!(c.handle(0, sid(2), Input::Start), Step::idle());
        assert_eq!(c.state(sid(2)), None);
    }

    #[test]
    fn stop_deregisters_then_stops() {
        let mut d = Dummy;
        let mut objs: [&mut dyn Object; 1] = [&mut d];
        let mut c = client(&mut objs, Policy::default());
        c.handle(0, sid(1), Input::Start);
        c.handle(0, sid(1), Input::RegisterAccepted { lifetime_s: 60 });
        assert_eq!(
            c.handle(1, sid(1), Input::Stop).action,
            Action::SendDeregister
        );
        assert_eq!(c.state(sid(1)), Some(State::Deregistering));
        assert_eq!(c.handle(2, sid(1), Input::Deregistered), Step::idle());
        assert_eq!(c.state(sid(1)), Some(State::Stopped));
    }

    #[test]
    fn observation_table_is_bounded_and_replaces_duplicates() {
        let mut d = Dummy;
        let mut objs: [&mut dyn Object; 1] = [&mut d];
        let mut c = client(&mut objs, Policy::default());

        c.observe(sid(1), p("/3/0/0"), b"a").unwrap();
        c.observe(sid(1), p("/3/0/1"), b"b").unwrap();
        c.observe(sid(1), p("/3/0/2"), b"c").unwrap();
        c.observe(sid(1), p("/3/0/3"), b"d").unwrap();
        assert_eq!(c.observation_count(), 4);
        assert_eq!(
            c.observe(sid(1), p("/3/0/4"), b"e"),
            Err(Error::CapacityExceeded)
        );

        c.observe(sid(1), p("/3/0/0"), b"a2").unwrap();
        assert_eq!(c.observation_count(), 4, "same path+server reuses its slot");

        assert!(c.cancel_observe(b"a2"));
        assert_eq!(c.observation_count(), 3);
        assert!(!c.cancel_observe(b"nope"));

        assert_eq!(
            c.observe(sid(1), p("/3/0/0"), &[0; 9]),
            Err(Error::Malformed),
            "token > 8 bytes"
        );
    }

    #[test]
    fn observing_requires_a_configured_server() {
        let mut d = Dummy;
        let mut objs: [&mut dyn Object; 1] = [&mut d];
        let mut c = client(&mut objs, Policy::default());
        assert_eq!(c.observe(sid(7), p("/3/0/0"), b"t"), Err(Error::NotFound));
    }

    #[test]
    fn observers_match_in_both_directions() {
        let mut d = Dummy;
        let mut objs: [&mut dyn Object; 1] = [&mut d];
        let mut c = client(&mut objs, Policy::default());

        c.observe(sid(1), p("/3"), b"obj").unwrap();
        c.observe(sid(1), p("/3/0/1"), b"res").unwrap();
        c.observe(sid(1), p("/4/0"), b"other").unwrap();

        assert_eq!(c.observers_of(p("/3/0/1")).count(), 2);
        assert_eq!(c.observers_of(p("/3/0")).count(), 2);
        assert_eq!(c.observers_of(p("/5")).count(), 0);
    }

    #[test]
    fn object_registry_lookup() {
        let mut d = Dummy;
        let mut objs: [&mut dyn Object; 1] = [&mut d];
        let mut c = client(&mut objs, Policy::default());
        assert!(c.object(3).is_some());
        assert!(c.object(99).is_none());
        assert!(c.object_mut(3).is_some());
    }

    // ---- multi-server behaviour -------------------------------------------

    #[test]
    fn servers_are_configured_idempotently_and_bounded() {
        let mut d = Dummy;
        let mut objs: [&mut dyn Object; 1] = [&mut d];
        let mut c: Client<'_, '_, 2, 4> = Client::new(&mut objs, Policy::default());

        c.add_server(sid(1)).unwrap();
        c.add_server(sid(1)).unwrap(); // replaying a bootstrap write must not duplicate
        assert_eq!(c.servers().count(), 1);

        c.add_server(sid(2)).unwrap();
        assert_eq!(c.servers().count(), 2);
        assert_eq!(c.add_server(sid(3)), Err(Error::CapacityExceeded));
    }

    #[test]
    fn registrations_are_independent() {
        let mut d = Dummy;
        let mut objs: [&mut dyn Object; 1] = [&mut d];
        let mut c = multi(&mut objs);

        c.handle(0, sid(1), Input::Start);
        c.handle(0, sid(1), Input::RegisterAccepted { lifetime_s: 100 });
        c.handle(0, sid(2), Input::Start);

        assert_eq!(c.state(sid(1)), Some(State::Registered));
        assert_eq!(c.state(sid(2)), Some(State::Registering));

        // Server 2 failing must not disturb server 1.
        c.handle(0, sid(2), Input::RegisterRejected);
        assert_eq!(c.state(sid(1)), Some(State::Registered));

        // Distinct lifetimes are tracked per server.
        c.handle(0, sid(2), Input::RegisterAccepted { lifetime_s: 60 });
        assert_eq!(c.lifetime_s(sid(1)), Some(100));
        assert_eq!(c.lifetime_s(sid(2)), Some(60));
    }

    #[test]
    fn two_servers_may_observe_the_same_path() {
        let mut d = Dummy;
        let mut objs: [&mut dyn Object; 1] = [&mut d];
        let mut c = multi(&mut objs);

        c.observe(sid(1), p("/3/0/0"), b"t1").unwrap();
        c.observe(sid(2), p("/3/0/0"), b"t2").unwrap();
        assert_eq!(c.observation_count(), 2, "same path, different servers");
        assert_eq!(c.observation_count_for(sid(1)), 1);
        assert_eq!(c.observation_count_for(sid(2)), 1);
        assert_eq!(c.observers_of(p("/3/0/0")).count(), 2);
    }

    #[test]
    fn losing_one_registration_drops_only_its_observations() {
        let mut d = Dummy;
        let mut objs: [&mut dyn Object; 1] = [&mut d];
        let mut c = multi(&mut objs);

        for s in [sid(1), sid(2)] {
            c.handle(0, s, Input::Start);
            c.handle(0, s, Input::RegisterAccepted { lifetime_s: 100 });
            c.observe(s, p("/3/0/0"), if s == sid(1) { b"t1" } else { b"t2" })
                .unwrap();
        }
        assert_eq!(c.observation_count(), 2);

        // Server 1's update is rejected; server 2 is untouched.
        c.handle(1_000, sid(1), Input::Timeout);
        c.handle(1_100, sid(1), Input::UpdateRejected);

        assert_eq!(c.observation_count_for(sid(1)), 0);
        assert_eq!(c.observation_count_for(sid(2)), 1);
        assert_eq!(c.state(sid(2)), Some(State::Registered));
    }

    #[test]
    fn removing_a_server_forgets_its_observations() {
        let mut d = Dummy;
        let mut objs: [&mut dyn Object; 1] = [&mut d];
        let mut c = multi(&mut objs);

        c.observe(sid(1), p("/3/0/0"), b"t1").unwrap();
        c.observe(sid(2), p("/3/0/0"), b"t2").unwrap();

        assert!(c.remove_server(sid(1)));
        assert_eq!(c.state(sid(1)), None);
        assert_eq!(c.observation_count(), 1);
        assert_eq!(c.observation_count_for(sid(2)), 1);

        assert!(!c.remove_server(sid(1)), "already gone");
    }
}
