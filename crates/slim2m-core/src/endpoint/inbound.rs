//! Inbound messages: receive, response correlation, and request routing.

use super::*;

impl<'a, 'o: 'a, const S: usize, const O: usize, A: AccessControl, const T: usize>
    Endpoint<'a, 'o, S, O, A, T>
{
    /// A datagram arrived. Returns the reply to send, if any.
    ///
    /// Handles three kinds of traffic: a response to something we sent, a request from the
    /// server, and an empty ACK or RST.
    pub fn receive<'b>(
        &mut self,
        now: Millis,
        server: ServerId,
        datagram: &[u8],
        out: &'b mut [u8],
        rng: &mut impl Rng,
    ) -> Result<Option<Emit<'b>>, Error> {
        let message = Message::decode(datagram)?;
        self.receive_message(now, server, message, out, rng)
    }

    /// Process traffic received on the separately authenticated Bootstrap-Server session.
    ///
    /// A bootstrap account has no Short Server ID, so this entry point deliberately takes
    /// no `ServerId`. Requests are accepted only while one lifecycle is in the Bootstrap
    /// phase; outside that phase the same bytes are refused.
    pub fn receive_bootstrap<'b>(
        &mut self,
        now: Millis,
        datagram: &[u8],
        out: &'b mut [u8],
        rng: &mut impl Rng,
    ) -> Result<Option<Emit<'b>>, Error> {
        let message = Message::decode(datagram)?;
        let active = self
            .registrations
            .iter()
            .flatten()
            .find(|registration| {
                self.client.state(registration.server) == Some(State::Bootstrapping)
            })
            .map(|registration| registration.server);

        if message.is_response() || message.is_empty() {
            let Some(server) = active else {
                return Ok(None);
            };
            return self.receive_message(now, server, message, out, rng);
        }
        if !message.is_request() {
            return Err(Error::Malformed);
        }
        let Some(server) = active else {
            return self
                .respond_bootstrap(
                    self.registrations
                        .iter()
                        .flatten()
                        .next()
                        .map_or(Binding::Udp, |registration| registration.current_binding),
                    &message,
                    codes::UNAUTHORIZED,
                    ResponseBody::EMPTY,
                    out,
                )
                .map(Some);
        };

        const UNDERSTOOD: &[u16] = &[
            option::URI_PATH,
            option::CONTENT_FORMAT,
            option::ACCEPT,
            option::BLOCK1,
        ];
        let Answer { code, len, format } = if message.unknown_critical_option(UNDERSTOOD).is_some()
        {
            Answer::empty(codes::BAD_OPTION, ContentFormat::PlainText)
        } else {
            let path = message.uri_path();
            match (message.code, path) {
                (method::POST, _) if is_bootstrap_finish(&message) => {
                    let code = match self.complete_bootstrap(now, server) {
                        Ok(()) => codes::CHANGED,
                        Err(_) => codes::NOT_ACCEPTABLE,
                    };
                    Answer::empty(code, ContentFormat::PlainText)
                }
                (method::PUT, Ok(path))
                    if matches!(path.object(), Some(0 | 1)) && matches!(path.depth(), 1..=3) =>
                {
                    let code = match self.bootstrap_write(path, &message, Self::scratch(out)) {
                        Ok(()) => codes::CHANGED,
                        Err(error) => error_for(Operation::Write, error),
                    };
                    Answer::empty(code, ContentFormat::PlainText)
                }
                (method::DELETE, Ok(path)) if path.depth() <= 2 => {
                    let code = match self.bootstrap_delete(path) {
                        Ok(()) => codes::DELETED,
                        Err(error) => error_for(Operation::Delete, error),
                    };
                    Answer::empty(code, ContentFormat::PlainText)
                }
                (method::GET, Ok(path))
                    if message.option_uint(option::ACCEPT)
                        == Some(ContentFormat::LinkFormat.id() as u32)
                        && path.depth() <= 1 =>
                {
                    match self.bootstrap_discover(path, Self::scratch(out)) {
                        Ok(len) => Answer::content(len, ContentFormat::LinkFormat),
                        Err(error) => Answer::empty(
                            error_for(Operation::Discover, error),
                            ContentFormat::LinkFormat,
                        ),
                    }
                }
                (method::GET, Ok(path))
                    if matches!(path.object(), Some(1 | 2)) && matches!(path.depth(), 1 | 2) =>
                {
                    self.bootstrap_read(path, &message, out)
                }
                (method::POST, Ok(path)) if path == Path::ROOT => {
                    Answer::empty(codes::NOT_FOUND, ContentFormat::PlainText)
                }
                (method::POST, Err(_)) | (method::PUT | method::GET, Ok(_)) => {
                    Answer::empty(codes::NOT_FOUND, ContentFormat::PlainText)
                }
                _ => Answer::empty(codes::METHOD_NOT_ALLOWED, ContentFormat::PlainText),
            }
        };
        self.respond_bootstrap(
            self.current_binding(server).unwrap_or(Binding::Udp),
            &message,
            code,
            ResponseBody {
                len,
                format,
                ..ResponseBody::EMPTY
            },
            out,
        )
        .map(Some)
    }

    /// Process a Bootstrap-Pack response with explicit transaction workspace.
    ///
    /// `records` holds decoded metadata borrowing `datagram`; `rollback` holds snapshots
    /// of every replaced object. Neither payload nor credentials are retained by the
    /// endpoint. A malformed, partial, or inconsistent pack restores all snapshots and
    /// immediately falls back to an ordinary Bootstrap-Request.
    #[cfg(feature = "cbor")]
    pub fn receive_bootstrap_pack<'b, 'p>(
        &mut self,
        now: Millis,
        datagram: &'p [u8],
        records: &mut [Option<BootstrapPackRecord<'p>>],
        rollback: &mut [u8],
        out: &'b mut [u8],
        rng: &mut impl Rng,
    ) -> Result<Option<Emit<'b>>, Error>
    where
        'a: 'p,
        'o: 'p,
    {
        let message = Message::decode(datagram)?;
        let active = self
            .registrations
            .iter()
            .flatten()
            .find(|registration| {
                registration.in_flight == Some((message.id, Action::StartBootstrap))
            })
            .map(|registration| registration.server);
        let Some(server) = active else {
            return Ok(None);
        };
        if !self.bootstrap_pack_request || !message.is_response() {
            return self.receive_message(now, server, message, out, rng);
        }
        if !message.response_code().is_success() {
            return self.receive_message(now, server, message, out, rng);
        }
        self.retransmit.ack(message.id);
        self.clear_in_flight(server);
        let format = message
            .option_uint(option::CONTENT_FORMAT)
            .and_then(|id| u16::try_from(id).ok())
            .and_then(ContentFormat::from_id);
        let applied = if message.response_code() == codes::CONTENT
            && format == Some(ContentFormat::SenmlCbor)
        {
            self.apply_bootstrap_pack(message.payload, records, rollback)
                .and_then(|()| self.complete_bootstrap(now, server))
        } else {
            Err(Error::UnsupportedFormat)
        };
        if applied.is_err() {
            self.bootstrap_pack_request = false;
            return self.build(now, server, Action::StartBootstrap, None, out, rng);
        }
        Ok(None)
    }

    /// Process a datagram with RFC 7959 Block1 request assembly.
    ///
    /// Both the transfer metadata and complete-body storage are supplied by the caller,
    /// keeping payload capacity explicit on constrained targets. Calls without Block1 are
    /// identical to [`Endpoint::receive`].
    pub fn receive_blockwise<'b>(
        &mut self,
        now: Millis,
        server: ServerId,
        datagram: &[u8],
        buffers: BlockwiseBuffers<'b>,
        rng: &mut impl Rng,
    ) -> Result<Option<Emit<'b>>, Error> {
        let BlockwiseBuffers {
            receiver,
            body,
            response: out,
            max_szx,
        } = buffers;
        let message = Message::decode(datagram)?;
        self.mark_queue_activity(now, server);
        if message.is_request() && message.option(option::BLOCK1).is_some() {
            let Some(value) = message.option_uint(option::BLOCK1) else {
                return self
                    .respond(
                        server,
                        &message,
                        codes::BAD_OPTION,
                        ResponseBody::EMPTY,
                        out,
                    )
                    .map(Some);
            };
            let block = match Block::decode(value) {
                Ok(block) => block,
                Err(_) => {
                    return self
                        .respond(
                            server,
                            &message,
                            codes::BAD_OPTION,
                            ResponseBody::EMPTY,
                            out,
                        )
                        .map(Some);
                }
            };
            let key = match self
                .request_path(&message)
                .and_then(|path| TransferKey::new(server, message.code, path, message.token))
            {
                Ok(key) => key,
                Err(_) => {
                    return self
                        .respond(
                            server,
                            &message,
                            codes::BAD_REQUEST,
                            ResponseBody::EMPTY,
                            out,
                        )
                        .map(Some);
                }
            };
            match receiver.accept(key, block, message.payload, max_szx, body) {
                Ok(Block1Outcome::Continue(block1)) => {
                    return self
                        .respond(
                            server,
                            &message,
                            codes::CONTINUE,
                            ResponseBody {
                                block1: Some(block1),
                                ..ResponseBody::EMPTY
                            },
                            out,
                        )
                        .map(Some);
                }
                Ok(Block1Outcome::Complete { len }) => {
                    let assembled = message.with_payload(&body[..len]);
                    return self.receive_message(now, server, assembled, out, rng);
                }
                Err(error) => {
                    return self
                        .respond(
                            server,
                            &message,
                            error.response_code(),
                            ResponseBody::EMPTY,
                            out,
                        )
                        .map(Some);
                }
            }
        }
        self.receive_message(now, server, message, out, rng)
    }

    pub(super) fn receive_message<'b>(
        &mut self,
        now: Millis,
        server: ServerId,
        message: Message<'_>,
        out: &'b mut [u8],
        rng: &mut impl Rng,
    ) -> Result<Option<Emit<'b>>, Error> {
        self.mark_queue_activity(now, server);

        // Any ACK or RST closes the retransmission, whether or not it carries a response.
        let notification = self
            .notifications
            .iter()
            .flatten()
            .find(|notification| notification.id == message.id)
            .copied();
        let is_send = self
            .pending_send
            .is_some_and(|pending| pending.id == message.id);
        if matches!(message.ty, Type::Ack | Type::Rst) {
            self.retransmit.ack(message.id);
            self.clear_notification(message.id);
            if let Some(key) = notification.and_then(|notification| notification.historical_key) {
                if let Some(store) = self.notification_store.as_deref_mut() {
                    store.remove(key)?;
                }
            }
            if message.ty == Type::Rst {
                if let Some(notification) = notification {
                    self.cancel_notification_observation(notification);
                }
                if is_send {
                    self.pending_send = None;
                }
            }
        }

        if message.is_empty() {
            // A bare ACK means "received, response to follow separately". A bare RST means
            // the server could not process it at all.
            if message.ty == Type::Rst {
                if notification.is_some() || is_send {
                    return Ok(None);
                }
                self.clear_in_flight(server);
                return self.handle(now, server, Input::TransportLost, out, rng);
            }
            return Ok(None);
        }

        if message.is_response() {
            return self.on_response(now, server, &message, out, rng);
        }
        if message.is_request() {
            return self.on_request(now, server, &message, out, rng);
        }
        Err(Error::Malformed)
    }

    // -- responses ---------------------------------------------------------

    pub(super) fn on_response<'b>(
        &mut self,
        now: Millis,
        server: ServerId,
        message: &Message<'_>,
        out: &'b mut [u8],
        rng: &mut impl Rng,
    ) -> Result<Option<Emit<'b>>, Error> {
        if self
            .pending_send
            .is_some_and(|pending| pending.server == server && pending.id == message.id)
        {
            self.pending_send = None;
            return Ok(None);
        }
        let Some(action) = self.in_flight_action(server, message.id) else {
            // Not something we are waiting for. Ignoring is correct: a late response to an
            // abandoned exchange must not disturb the state machine.
            return Ok(None);
        };
        let code = message.response_code();
        if matches!(action, Action::SendRegister | Action::SendUpdate) {
            let active = self
                .find(server)
                .and_then(|registration| registration.block1);
            if let Some(block1) = active.filter(|block1| block1.action == action) {
                let negotiated = message
                    .option_uint(option::BLOCK1)
                    .and_then(|value| Block::decode(value).ok());
                let retry = if code == codes::CONTINUE {
                    negotiated.filter(|block| {
                        block1.offset.saturating_add(block1.last_len) < block1.total
                            && block.number == (block1.offset / (1usize << (block1.szx + 4))) as u32
                            && block.szx <= block1.szx
                    })
                } else if code == codes::ENTITY_TOO_LARGE {
                    negotiated.filter(|block| block.szx < block1.szx)
                } else {
                    None
                };
                if let Some(negotiated) = retry {
                    if let Some(registration) = self.find_mut(server) {
                        if let Some(state) = &mut registration.block1 {
                            if code == codes::CONTINUE {
                                state.offset = state.offset.saturating_add(state.last_len);
                            }
                            state.szx = negotiated.szx;
                        }
                    }
                    self.clear_in_flight(server);
                    return self.build(now, server, action, None, out, rng);
                }
                if code == codes::CONTINUE {
                    self.clear_in_flight(server);
                    if let Some(registration) = self.find_mut(server) {
                        registration.block1 = None;
                    }
                    return Err(Error::Malformed);
                }
            }
        }
        self.clear_in_flight(server);
        if let Some(registration) = self.find_mut(server) {
            registration.block1 = None;
        }
        let registration_version = self
            .find(server)
            .map_or(self.default_version, |registration| registration.version);

        let input = match action {
            Action::StartBootstrap => {
                if self.bootstrap_pack_request {
                    if !code.is_success() {
                        self.bootstrap_pack_request = false;
                        return self.build(now, server, Action::StartBootstrap, None, out, rng);
                    }
                    // Applying the returned pack requires a caller rollback workspace.
                    // The dedicated receive entry point is added with the atomic decoder;
                    // never treat an unapplied 2.05 as successful Bootstrap.
                    return Err(Error::ResourceUnavailable);
                }
                // A successful Bootstrap-Request establishes the Bootstrap Session.
                // Remain in the Bootstrap phase until `/bs` Bootstrap-Finish arrives;
                // the EXCHANGE_LIFETIME lifecycle deadline remains authoritative.
                if code.is_success() {
                    return Ok(None);
                }
                Input::BootstrapFailed
            }
            Action::SendRegister => match classify_register(code) {
                RegistrationOutcome::Accepted => {
                    let location = Location::from_response(message)?;
                    self.set_location(server, location);
                    Input::RegisterAccepted {
                        lifetime_s: self.client.lifetime_s(server).unwrap_or(300),
                    }
                }
                RegistrationOutcome::VersionMismatch if registration_version == Version::V1_2 => {
                    // Core §5.1 negotiation: retry immediately at the supported floor,
                    // changing the request rather than backing off and resending 1.2.
                    if let Some(registration) = self.find_mut(server) {
                        registration.version = Version::V1_1;
                    }
                    return self.build(now, server, Action::SendRegister, None, out, rng);
                }
                RegistrationOutcome::VersionMismatch => Input::RegisterVersionMismatch,
                RegistrationOutcome::Rejected | RegistrationOutcome::Retry => {
                    Input::RegisterRejected
                }
            },
            Action::SendUpdate => match classify_update(code) {
                RegistrationOutcome::Accepted => Input::UpdateAccepted,
                _ => Input::UpdateRejected,
            },
            Action::SendDeregister => Input::Deregistered,
            _ => return Ok(None),
        };
        self.handle(now, server, input, out, rng)
    }

    // -- requests ----------------------------------------------------------

    pub(super) fn on_request<'b>(
        &mut self,
        now: Millis,
        server: ServerId,
        message: &Message<'_>,
        out: &'b mut [u8],
        rng: &mut impl Rng,
    ) -> Result<Option<Emit<'b>>, Error> {
        let registration_index = self
            .registrations
            .iter()
            .position(|entry| entry.is_some_and(|registration| registration.server == server))
            .ok_or(Error::NotFound)?;
        if self.request_requires_freshness(message)? {
            let supplied = message.option(option::ECHO).and_then(echo_value);
            let registration = self
                .registrations
                .get_mut(registration_index)
                .and_then(Option::as_mut)
                .ok_or(Error::NotFound)?;
            let accepted = registration
                .echo_challenge
                .is_some_and(|(nonce, expires)| supplied == Some(nonce) && now <= expires);
            let duplicate = registration
                .accepted_echo
                .is_some_and(|(nonce, id, expires)| {
                    supplied == Some(nonce) && message.id == id && now <= expires
                });
            if accepted {
                let nonce = supplied.ok_or(Error::Malformed)?;
                registration.echo_challenge = None;
                registration.accepted_echo =
                    Some((nonce, message.id, now.saturating_add(ECHO_LIFETIME_MS)));
            } else if !duplicate {
                let nonce = match registration.echo_challenge {
                    Some((nonce, expires)) if now <= expires => nonce,
                    _ => {
                        let mut bytes = [0u8; 8];
                        rng.fill(&mut bytes)?;
                        let nonce = u64::from_be_bytes(bytes);
                        registration.echo_challenge =
                            Some((nonce, now.saturating_add(ECHO_LIFETIME_MS)));
                        nonce
                    }
                };
                return self
                    .respond(
                        server,
                        message,
                        codes::UNAUTHORIZED,
                        ResponseBody {
                            echo: Some(nonce),
                            ..ResponseBody::EMPTY
                        },
                        out,
                    )
                    .map(Some);
            }
        }
        // Deduplicate before touching the data model: a retransmitted Execute must not
        // fire twice. The cache holds the code, not the payload — see `exchange::Dedup`.
        if let Seen::Duplicate(replied) = self.dedup[registration_index].check(message.id, now) {
            let code = replied.unwrap_or(codes::SERVICE_UNAVAILABLE);
            let block1 = message
                .option_uint(option::BLOCK1)
                .and_then(|value| Block::decode(value).ok());
            return self
                .respond(
                    server,
                    message,
                    code,
                    ResponseBody {
                        block1,
                        ..ResponseBody::EMPTY
                    },
                    out,
                )
                .map(Some);
        }

        // RFC 7252 §5.4.1: a critical option we do not understand must be refused rather
        // than ignored, or we would answer a question we did not read.
        const UNDERSTOOD: &[u16] = &[
            option::URI_PATH,
            option::URI_QUERY,
            option::CONTENT_FORMAT,
            option::ACCEPT,
            option::OBSERVE,
            option::BLOCK1,
            option::BLOCK2,
        ];
        if message.unknown_critical_option(UNDERSTOOD).is_some() {
            self.dedup[registration_index].replied(message.id, codes::BAD_OPTION);
            return self
                .respond(server, message, codes::BAD_OPTION, ResponseBody::EMPTY, out)
                .map(Some);
        }
        if message.option(option::OBSERVE).is_some()
            && !matches!(message.option_uint(option::OBSERVE), Some(0 | 1))
        {
            self.dedup[registration_index].replied(message.id, codes::BAD_OPTION);
            return self
                .respond(server, message, codes::BAD_OPTION, ResponseBody::EMPTY, out)
                .map(Some);
        }

        self.response_location = None;
        let Answer {
            mut code,
            mut len,
            format,
        } = self.dispatch(now, server, message, out);
        let mut block2 = None;
        if code == codes::CONTENT && len > 0 {
            let max_szx = response_block_szx(out.len());
            let requested = if message.option(option::BLOCK2).is_some() {
                match message
                    .option_uint(option::BLOCK2)
                    .and_then(|value| Block::decode(value).ok())
                {
                    Some(block) => Some(block),
                    None => {
                        code = codes::BAD_OPTION;
                        len = 0;
                        None
                    }
                }
            } else if len > (1usize << (max_szx + 4)) {
                Some(Block {
                    number: 0,
                    more: false,
                    szx: max_szx,
                })
            } else {
                None
            };
            if code == codes::CONTENT {
                if let Some(requested) = requested {
                    let offset = requested.offset().unwrap_or(usize::MAX);
                    let selected = {
                        let scratch = Self::scratch(out);
                        select_block2(&scratch[..len], requested, max_szx)
                    };
                    match selected {
                        Ok(selected) => {
                            let selected_len = selected.payload.len();
                            block2 = Some(selected.block);
                            Self::scratch(out).copy_within(offset..offset + selected_len, 0);
                            len = selected_len;
                        }
                        Err(_) => {
                            code = codes::BAD_OPTION;
                            len = 0;
                        }
                    }
                }
            }
        }
        if matches!(code, codes::CREATED | codes::DELETED) {
            self.mark_object_list_dirty();
        }
        if code == codes::CONTENT
            && message.code == method::GET
            && message.option_uint(option::OBSERVE) == Some(1)
        {
            self.client.cancel_observe_for(server, message.token);
        }
        let composite_observe = if code == codes::CONTENT
            && message.code == method::FETCH
            && message.option_uint(option::OBSERVE) == Some(0)
        {
            match self.register_observation_composite(server, message, format, now) {
                Ok(()) => Some(0),
                Err(error) => {
                    let code = error_for(Operation::Read, error);
                    self.dedup[registration_index].replied(message.id, code);
                    return self
                        .respond(
                            server,
                            message,
                            code,
                            ResponseBody {
                                len: 0,
                                format,
                                ..ResponseBody::EMPTY
                            },
                            out,
                        )
                        .map(Some);
                }
            }
        } else {
            None
        };
        let observe = if code == codes::CONTENT
            && message.code == method::GET
            && message.option_uint(option::OBSERVE) == Some(0)
        {
            let path = self.request_path(message);
            match path.and_then(|path| {
                self.client
                    .observe_with_format(server, path, message.token, format)
            }) {
                Ok(()) => {
                    let path = path.unwrap_or(Path::ROOT);
                    let value = self.numeric_value(path);
                    let pmax = self.attributes.effective(server, path).effective_pmax();
                    if let Some(observation) = self.client.observation_mut(server, message.token) {
                        observation.last_sent_at = Some(now);
                        observation.last_sample = value;
                        observation.last_sent_value = value;
                        observation.due_at = pmax.map(|seconds| now + seconds as Millis * 1_000);
                    }
                    Some(0)
                }
                Err(error) => {
                    let code = error_for(Operation::Read, error);
                    self.dedup[registration_index].replied(message.id, code);
                    return self
                        .respond(
                            server,
                            message,
                            code,
                            ResponseBody {
                                len: 0,
                                format,
                                observe: None,
                                location: None,
                                block1: None,
                                block2: None,
                                echo: None,
                            },
                            out,
                        )
                        .map(Some);
                }
            }
        } else {
            composite_observe
        };
        self.dedup[registration_index].replied(message.id, code);
        let location = self.response_location.take();
        self.respond(
            server,
            message,
            code,
            ResponseBody {
                len,
                format,
                observe,
                location,
                block1: message
                    .option_uint(option::BLOCK1)
                    .and_then(|value| Block::decode(value).ok()),
                block2,
                echo: None,
            },
            out,
        )
        .map(Some)
    }

    pub(super) fn request_requires_freshness(&self, message: &Message<'_>) -> Result<bool, Error> {
        if !matches!(
            message.code,
            method::POST | method::PUT | method::DELETE | method::IPATCH
        ) {
            return Ok(false);
        }
        let path = self.request_path(message)?;
        Ok(self
            .freshness_paths
            .iter()
            .flatten()
            .any(|required| required.contains(&path)))
    }
}
