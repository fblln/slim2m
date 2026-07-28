//! Information Reporting: poll, Notify, Send, observation storage and flushing.

use super::*;

impl<'a, 'o: 'a, const S: usize, const O: usize, A: AccessControl, const T: usize>
    Endpoint<'a, 'o, S, O, A, T>
{
    /// Drive one server's lifecycle from an application event, e.g. [`Input::Start`].
    ///
    /// Returns the message to send, if the state machine asked for one.
    pub fn handle<'b>(
        &mut self,
        now: Millis,
        server: ServerId,
        input: Input,
        out: &'b mut [u8],
        rng: &mut impl Rng,
    ) -> Result<Option<Emit<'b>>, Error> {
        if matches!(input, Input::Start | Input::TransportLost) {
            let binding = self.select_future_binding(server)?;
            if let Some(registration) = self.find_mut(server) {
                registration.current_binding = binding;
                registration.pending_binding = None;
            }
        }
        let step = self.client.handle(now, server, input);
        if let Some(reg) = self.find_mut(server) {
            reg.wake_at = step.wake_at;
        }
        self.act(now, server, step.action, out, rng)
    }

    /// Report that the host's source IP address changed.
    ///
    /// Transport §6.4.3 requires a fresh Register in NoSec because the server identifies
    /// that registration by source address. Under DTLS the security session identifies
    /// the client, so the same event does nothing.
    pub fn local_address_changed<'b>(
        &mut self,
        now: Millis,
        server: ServerId,
        security: TransportSecurity,
        out: &'b mut [u8],
        rng: &mut impl Rng,
    ) -> Result<Option<Emit<'b>>, Error> {
        match security {
            TransportSecurity::NoSec => self.handle(now, server, Input::TransportLost, out, rng),
            TransportSecurity::Dtls => Ok(None),
        }
    }

    /// Send an unsolicited multi-resource report to one registered server's `/dp`.
    ///
    /// Paths must identify Resources or Resource Instances. Invalid, unreadable, or
    /// unauthorized selections are omitted as Core §6.4.6 requires. At most eight paths
    /// may be outstanding; the metadata is retained so a dropped confirmable is retried by
    /// [`Endpoint::poll`]. Returns `Ok(None)` when the Server object's optional Mute Send
    /// resource is true.
    pub fn send<'b>(
        &mut self,
        now: Millis,
        server: ServerId,
        paths: &[Path],
        out: &'b mut [u8],
        rng: &mut impl Rng,
    ) -> Result<Option<Emit<'b>>, Error> {
        let times = [None; MAX_SEND_PATHS];
        self.send_records(now, server, paths, &times, out, rng)
    }

    /// Send an unsolicited report whose records retain distinct Unix timestamps.
    ///
    /// Repeating a path is allowed when its timestamp differs, which represents
    /// historical samples of the same resource. At most eight records may be pending.
    pub fn send_timestamped<'b>(
        &mut self,
        now: Millis,
        server: ServerId,
        records: &[(Path, f64)],
        out: &'b mut [u8],
        rng: &mut impl Rng,
    ) -> Result<Option<Emit<'b>>, Error> {
        if records.len() > MAX_SEND_PATHS {
            return Err(Error::CapacityExceeded);
        }
        let mut paths = [Path::ROOT; MAX_SEND_PATHS];
        let mut times = [None; MAX_SEND_PATHS];
        for (index, (path, time)) in records.iter().copied().enumerate() {
            paths[index] = path;
            times[index] = Some(time);
        }
        self.send_records(now, server, &paths[..records.len()], &times, out, rng)
    }

    pub(super) fn send_records<'b>(
        &mut self,
        now: Millis,
        server: ServerId,
        paths: &[Path],
        times: &[Option<f64>; MAX_SEND_PATHS],
        out: &'b mut [u8],
        rng: &mut impl Rng,
    ) -> Result<Option<Emit<'b>>, Error> {
        if self.client.state(server) != Some(State::Registered) {
            return Err(Error::ResourceUnavailable);
        }
        if self.send_muted(server)? {
            return Ok(None);
        }
        if paths.is_empty() || paths.len() > MAX_SEND_PATHS {
            return Err(Error::CapacityExceeded);
        }
        if self.pending_send.is_some() {
            return Err(Error::CapacityExceeded);
        }
        let id = self.take_message_id();
        let mut stored = [Path::ROOT; MAX_SEND_PATHS];
        stored[..paths.len()].copy_from_slice(paths);
        let pending = PendingSend {
            id,
            server,
            paths: stored,
            times: *times,
            len: paths.len() as u8,
        };
        let emit = self.render_send(pending, out)?;
        self.retransmit.track(id, now, rng)?;
        self.pending_send = Some(pending);
        self.mark_queue_activity(now, server);
        Ok(Some(emit))
    }

    /// Timers fired, or nothing arrived. Emits whatever is now due.
    ///
    /// Call in a loop until it returns `None`: a device that slept through several
    /// deadlines has more than one thing to do.
    pub fn poll<'b>(
        &mut self,
        now: Millis,
        out: &'b mut [u8],
        rng: &mut impl Rng,
    ) -> Result<Option<Emit<'b>>, Error> {
        // Retransmission first: a message already on the wire outranks a new one, and
        // giving up on it is what feeds TransportLost into the lifecycle.
        match self.retransmit.poll(now) {
            Some(Retransmit::Send(id)) => {
                if let Some(reg) = self.by_message_id(id) {
                    let (server, action) = (reg.server, reg.in_flight.map(|(_, a)| a));
                    if let Some(action) = action {
                        // Rebuild rather than cache the bytes: the core owns no buffers,
                        // and a Register is deterministic given the same state.
                        return self.build(now, server, action, Some(id), out, rng);
                    }
                }
                if let Some(notification) = self
                    .notifications
                    .iter()
                    .flatten()
                    .find(|notification| notification.id == id)
                    .copied()
                {
                    if self
                        .authorize(notification.server, notification.path, Operation::Read)
                        .is_err()
                    {
                        self.retransmit.ack(id);
                        self.clear_notification(id);
                        if let Some(key) = notification.historical_key {
                            if let Some(store) = self.notification_store.as_deref_mut() {
                                store.remove(key)?;
                            }
                        }
                        self.cancel_notification_observation(notification);
                        return Ok(None);
                    }
                    let server = notification.server;
                    let emit = self.render_notification(notification, out)?;
                    self.mark_queue_activity(now, server);
                    return Ok(Some(emit));
                }
                if let Some(pending) = self.pending_send.filter(|pending| pending.id == id) {
                    let server = pending.server;
                    let emit = self.render_send(pending, out)?;
                    self.mark_queue_activity(now, server);
                    return Ok(Some(emit));
                }
                return Ok(None);
            }
            Some(Retransmit::GiveUp(id)) => {
                if let Some((server, action)) = self
                    .by_message_id(id)
                    .map(|reg| (reg.server, reg.in_flight.map(|(_, action)| action)))
                {
                    self.clear_in_flight(server);
                    let input = if action == Some(Action::StartBootstrap) {
                        Input::BootstrapFailed
                    } else {
                        Input::TransportLost
                    };
                    return self.handle(now, server, input, out, rng);
                }
                if self.pending_send.is_some_and(|pending| pending.id == id) {
                    self.pending_send = None;
                    return Ok(None);
                }
                self.clear_notification(id);
                return Ok(None);
            }
            None => {}
        }

        // Bootstrap-Finish must be answered on the bootstrap session before Register is
        // sent on a different account/session. The transition is already committed, but
        // its wire action waits for the caller's next poll.
        let pending = self
            .registrations
            .iter()
            .flatten()
            .find_map(|registration| {
                registration
                    .pending_action
                    .map(|action| (registration.server, action))
            });
        if let Some((server, action)) = pending {
            if let Some(registration) = self.find_mut(server) {
                registration.pending_action = None;
            }
            return self.act(now, server, action, out, rng);
        }

        // A Create/Delete response has priority over its Registration Update. Once the
        // caller has sent that response and polls again, emit the changed object list.
        let changed = self
            .registrations
            .iter()
            .flatten()
            .find(|registration| {
                (registration.object_list_dirty || registration.update_triggered)
                    && self.client.state(registration.server) == Some(State::Registered)
            })
            .map(|registration| registration.server);
        if let Some(server) = changed {
            return self.handle(now, server, Input::Timeout, out, rng);
        }

        // Then any registration timer that has come due.
        let due = self
            .registrations
            .iter()
            .flatten()
            .find(|reg| reg.wake_at.is_some_and(|at| at <= now))
            .map(|reg| reg.server);
        if let Some(server) = due {
            // Cleared before handling, so a state that arms no new timer does not
            // leave the old deadline behind to fire again immediately.
            if let Some(reg) = self.find_mut(server) {
                reg.wake_at = None;
            }
            return self.handle(now, server, Input::Timeout, out, rng);
        }

        // Core §7.3.2 says to empty historical queues as soon as connectivity is known to
        // be restored. Oldest-first also preserves the measurement order.
        let historical_server = self
            .registrations
            .iter()
            .flatten()
            .find(|registration| {
                self.client.state(registration.server) == Some(State::Registered)
                    && self
                        .notification_store
                        .as_deref()
                        .is_some_and(|store| store.has_notifications(registration.server))
                    && !self
                        .notifications
                        .iter()
                        .flatten()
                        .any(|notification| notification.historical_key.is_some())
            })
            .map(|registration| registration.server);
        if let Some(server) = historical_server {
            return self.flush_stored(now, server, out, rng);
        }

        while let Some(observation) = self.client.due_observation(now) {
            if self
                .authorize(observation.server, observation.path, Operation::Read)
                .is_err()
            {
                if observation.composite {
                    self.client
                        .cancel_composite_by_token(observation.server, observation.token());
                } else {
                    self.client
                        .cancel_observe_for(observation.server, observation.token());
                }
                continue;
            }
            return self.emit_observation(now, observation, out, rng).map(Some);
        }
        Ok(None)
    }

    /// Emit the next notification affected by `changed`.
    ///
    /// Set `cursor` to zero before the first call and call again until `None`. The cursor
    /// makes fan-out explicit without an allocation or a notification queue hidden inside
    /// the core. Unrelated observations are never visited.
    pub fn notify_changed<'b>(
        &mut self,
        now: Millis,
        changed: Path,
        cursor: &mut usize,
        out: &'b mut [u8],
        rng: &mut impl Rng,
    ) -> Result<Option<Emit<'b>>, Error> {
        self.notify_changed_at(now, None, changed, cursor, out, rng)
    }

    /// Emit or store the next notification affected by `changed`, retaining change time.
    ///
    /// `unix_time` is the wall-clock time of the measurement, in seconds since the Unix
    /// epoch. When the server is offline, eligible observations are encoded immediately
    /// into the attached [`NotificationStore`]; a later [`Endpoint::poll`] flushes the
    /// original value and timestamp after registration is restored.
    pub fn notify_changed_timestamped<'b>(
        &mut self,
        now: Millis,
        unix_time: f64,
        changed: Path,
        cursor: &mut usize,
        out: &'b mut [u8],
        rng: &mut impl Rng,
    ) -> Result<Option<Emit<'b>>, Error> {
        self.notify_changed_at(now, Some(unix_time), changed, cursor, out, rng)
    }

    pub(super) fn notify_changed_at<'b>(
        &mut self,
        now: Millis,
        unix_time: Option<f64>,
        changed: Path,
        cursor: &mut usize,
        out: &'b mut [u8],
        rng: &mut impl Rng,
    ) -> Result<Option<Emit<'b>>, Error> {
        let observation = loop {
            let Some(observation) = self.client.observers_of(changed).nth(*cursor).copied() else {
                return Ok(None);
            };
            *cursor += 1;
            if self
                .authorize(observation.server, observation.path, Operation::Read)
                .is_err()
            {
                if observation.composite {
                    self.client
                        .cancel_composite_by_token(observation.server, observation.token());
                } else {
                    self.client
                        .cancel_observe_for(observation.server, observation.token());
                }
                // Removal compacts the logical iterator, so keep the cursor on this slot.
                *cursor -= 1;
                continue;
            }
            let attributes = self
                .attributes
                .effective(observation.server, observation.path);
            let current = self.numeric_value(observation.path);
            let current_edge = self.boolean_value(observation.path);
            let conditioned = attributes.gt.is_some()
                || attributes.lt.is_some()
                || attributes.st.is_some()
                || attributes.edge.is_some();
            let crossed_gt = match (observation.last_sample, current, attributes.gt) {
                (Some(previous), Some(current), Some(gt)) => {
                    (previous <= gt.value()) != (current <= gt.value())
                }
                _ => false,
            };
            let crossed_lt = match (observation.last_sample, current, attributes.lt) {
                (Some(previous), Some(current), Some(lt)) => {
                    (previous < lt.value()) != (current < lt.value())
                }
                _ => false,
            };
            let stepped = match (observation.last_sent_value, current, attributes.st) {
                (Some(previous), Some(current), Some(step)) => {
                    let difference = if current >= previous {
                        current - previous
                    } else {
                        previous - current
                    };
                    difference >= step.value()
                }
                _ => false,
            };
            let crossed_edge = match (observation.last_sample, current_edge, attributes.edge) {
                (Some(previous), Some(current), Some(0)) => previous != 0.0 && !current,
                (Some(previous), Some(current), Some(1)) => previous == 0.0 && current,
                _ => false,
            };
            let triggered = !conditioned || crossed_gt || crossed_lt || stepped || crossed_edge;

            if let Some(stored) = self.client.observation_path_mut(
                observation.server,
                observation.token(),
                observation.path,
            ) {
                stored.last_sample = current;
            }
            if !triggered {
                continue;
            }

            let earliest = observation
                .last_sent_at
                .unwrap_or(now)
                .saturating_add(attributes.pmin.unwrap_or(0) as Millis * 1_000);
            if now < earliest {
                if let Some(stored) = self.client.observation_path_mut(
                    observation.server,
                    observation.token(),
                    observation.path,
                ) {
                    stored.due_at = Some(stored.due_at.map_or(earliest, |due| due.min(earliest)));
                }
                continue;
            }
            break observation;
        };

        let unavailable = match self.client.state(observation.server) {
            Some(State::Registered | State::Updating) | None => false,
            // A never-started sans-I/O endpoint is useful for deterministic reporting
            // tests and has no offline session to preserve. A stopped endpoint with a
            // registration location has genuinely been disabled/disconnected.
            Some(State::Stopped) => self.location(observation.server).is_some(),
            Some(_) => true,
        };
        if unavailable {
            self.store_observation(now, observation, unix_time, out)?;
            Ok(None)
        } else {
            self.emit_observation(now, observation, out, rng).map(Some)
        }
    }

    pub(super) fn store_observation(
        &mut self,
        now: Millis,
        observation: crate::machine::Observation,
        unix_time: Option<f64>,
        out: &mut [u8],
    ) -> Result<(), Error> {
        #[cfg(feature = "cbor")]
        {
            self.store_observation_cbor(now, observation, unix_time, out)
        }
        #[cfg(not(feature = "cbor"))]
        {
            let _ = (now, observation, unix_time, out);
            Err(Error::UnsupportedFormat)
        }
    }

    #[cfg(feature = "cbor")]
    pub(super) fn store_observation_cbor(
        &mut self,
        now: Millis,
        observation: crate::machine::Observation,
        unix_time: Option<f64>,
        out: &mut [u8],
    ) -> Result<(), Error> {
        if !self.notification_storing_enabled(observation.server)? {
            return Ok(());
        }

        let mut paths = [Path::ROOT; MAX_HISTORICAL_PATHS];
        let mut limits = [0usize; MAX_HISTORICAL_PATHS];
        let mut len = 0usize;
        let mut index = 0usize;
        loop {
            let path = if observation.composite {
                self.client
                    .composite_path_at(observation.server, observation.token(), index)
            } else {
                (index == 0).then_some(observation.path)
            };
            let Some(path) = path else {
                break;
            };
            if let Some(limit) = self
                .attributes
                .effective(observation.server, path)
                .hqmax
                .filter(|limit| *limit > 0)
            {
                if len == MAX_HISTORICAL_PATHS {
                    return Err(Error::CapacityExceeded);
                }
                paths[len] = path;
                limits[len] = limit as usize;
                len += 1;
            }
            index += 1;
        }

        // Core §7.3.2 excludes components without a positive hqmax from stored
        // notifications. With no eligible component there is deliberately no queue entry.
        if len == 0 {
            return Ok(());
        }
        let Some(_) = self.notification_store else {
            // A true Server /1/x/6 plus hqmax>0 requires real storage. Surface the missing
            // caller provision instead of silently claiming the notification survived.
            return Err(Error::ResourceUnavailable);
        };

        {
            let store = self.notification_store.as_deref_mut().unwrap();
            for (&path, &limit) in paths[..len].iter().zip(&limits[..len]) {
                while store.count(observation.server, path) >= limit {
                    if !store.discard_oldest(observation.server, Some(path)) {
                        return Err(Error::ResourceUnavailable);
                    }
                }
            }
        }

        let payload_len = {
            let mut senml = SenmlEncoder::new_prefixed(
                Path::ROOT,
                self.alternate_prefix(),
                None,
                len as u32,
                Self::scratch(out),
            )?;
            for path in paths[..len].iter().copied() {
                let value = self
                    .send_value(observation.server, path)
                    .ok_or(Error::NotFound)?;
                senml.push(SenmlRecord {
                    path,
                    time: unix_time,
                    value,
                })?;
            }
            senml.finish()?
        };
        let sequence = self.next_observe & 0x00ff_ffff;
        self.next_observe = (sequence + 1) & 0x00ff_ffff;
        let confirmable = paths[..len]
            .iter()
            .copied()
            .any(|path| self.attributes.effective(observation.server, path).con != Some(0));
        let historical = HistoricalNotification::new(
            observation.server,
            &paths[..len],
            confirmable,
            observation.composite,
            observation.token(),
            sequence,
        )?;
        let payload = &Self::scratch(out)[..payload_len];
        let first = self
            .notification_store
            .as_deref_mut()
            .unwrap()
            .push(historical, payload);
        if first == Err(Error::CapacityExceeded) {
            let store = self.notification_store.as_deref_mut().unwrap();
            if !store.discard_oldest(observation.server, None) {
                return Err(Error::CapacityExceeded);
            }
            store.push(historical, payload)?;
        } else {
            first?;
        }

        for path in paths[..len].iter().copied() {
            let value = self.numeric_value(path);
            if let Some(stored) =
                self.client
                    .observation_path_mut(observation.server, observation.token(), path)
            {
                stored.last_sent_at = Some(now);
                stored.last_sample = value;
                stored.last_sent_value = value;
            }
        }
        Ok(())
    }

    /// Emit the oldest stored notification after this server is registered again.
    ///
    /// Confirmable entries remain in caller storage until ACK/RST. If retransmission gives
    /// up they stay queued for the next reconnect; non-confirmable entries are removed as
    /// soon as their one permitted transmission is produced.
    pub fn flush_stored<'b>(
        &mut self,
        now: Millis,
        server: ServerId,
        out: &'b mut [u8],
        rng: &mut impl Rng,
    ) -> Result<Option<Emit<'b>>, Error> {
        if self.client.state(server) != Some(State::Registered)
            || self
                .notifications
                .iter()
                .flatten()
                .any(|notification| notification.historical_key.is_some())
        {
            return Ok(None);
        }
        let Some(store) = self.notification_store.as_deref() else {
            return Ok(None);
        };
        let Some((key, historical, payload_len)) = store.oldest(server, Self::scratch(out))? else {
            return Ok(None);
        };
        let id = self.take_message_id();
        let mut token = [0u8; 8];
        token[..historical.token().len()].copy_from_slice(historical.token());
        let pending = PendingNotification {
            id,
            server,
            path: historical.paths()[0],
            format: ContentFormat::SenmlCbor,
            confirmable: historical.confirmable(),
            token,
            token_len: historical.token().len() as u8,
            sequence: historical.sequence(),
            composite: historical.composite(),
            historical_key: Some(key),
        };
        if pending.confirmable {
            self.retransmit.track(id, now, rng)?;
        } else if let Some(slot) = self.notifications.iter_mut().find(|slot| {
            slot.is_some_and(|previous| {
                !previous.confirmable
                    && previous.server == pending.server
                    && previous.token() == pending.token()
            })
        }) {
            *slot = None;
        }
        let slot = self
            .notifications
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(Error::CapacityExceeded)?;
        *slot = Some(pending);

        let split = out.len() - out.len() / SCRATCH_DIVISOR;
        let (head, scratch) = out.split_at_mut(split);
        let ty = if pending.confirmable {
            Type::Con
        } else {
            Type::Non
        };
        let mut encoder = Encoder::new(head, ty, codes::CONTENT.as_u8(), id, pending.token())?;
        encoder.option_uint(option::OBSERVE, pending.sequence)?;
        encoder.option_uint(option::CONTENT_FORMAT, ContentFormat::SenmlCbor.id() as u32)?;
        encoder.payload(&scratch[..payload_len])?;
        let len = encoder.finish();
        if !pending.confirmable {
            self.notification_store
                .as_deref_mut()
                .unwrap()
                .remove(key)?;
            if let Some(stored) = self
                .notifications
                .iter_mut()
                .flatten()
                .find(|notification| notification.id == id)
            {
                stored.historical_key = None;
            }
        }
        self.mark_queue_activity(now, server);
        Ok(Some(Emit {
            destination: Destination::Server(server),
            binding: self.current_binding(server).unwrap_or(Binding::Udp),
            bytes: &head[..len],
        }))
    }

    pub(super) fn emit_observation<'b>(
        &mut self,
        now: Millis,
        observation: crate::machine::Observation,
        out: &'b mut [u8],
        rng: &mut impl Rng,
    ) -> Result<Emit<'b>, Error> {
        // Reuse the Read rendering path with the representation remembered when Observe
        // was established. Initial and subsequent values therefore cannot drift into
        // different formats.
        let (payload_len, format) = if observation.composite {
            #[cfg(feature = "cbor")]
            {
                (
                    self.render_composite_observation(
                        observation.server,
                        observation.token(),
                        Self::scratch(out),
                    )?,
                    ContentFormat::SenmlCbor,
                )
            }
            #[cfg(not(feature = "cbor"))]
            return Err(Error::UnsupportedFormat);
        } else {
            let mut request_buf = [0u8; 48];
            let mut request = Encoder::new(
                &mut request_buf,
                Type::Con,
                method::GET,
                1,
                observation.token(),
            )?;
            request.uri_path(observation.path)?;
            request.option_uint(option::ACCEPT, observation.format.id() as u32)?;
            let request_len = request.finish();
            let request = Message::decode(&request_buf[..request_len])?;
            let answer = self.read(observation.server, observation.path, &request, out);
            if answer.code != codes::CONTENT {
                return Err(Error::NotFound);
            }
            (answer.len, answer.format)
        };

        let id = self.take_message_id();
        let sequence = self.next_observe & 0x00ff_ffff;
        self.next_observe = (sequence + 1) & 0x00ff_ffff;
        let mut token = [0u8; 8];
        token[..observation.token().len()].copy_from_slice(observation.token());
        let pending = PendingNotification {
            id,
            server: observation.server,
            path: observation.path,
            format,
            confirmable: self
                .attributes
                .effective(observation.server, observation.path)
                .con
                != Some(0),
            token,
            token_len: observation.token().len() as u8,
            sequence,
            composite: observation.composite,
            historical_key: None,
        };
        if pending.confirmable {
            self.retransmit.track(id, now, rng)?;
        } else if let Some(slot) = self.notifications.iter_mut().find(|slot| {
            slot.is_some_and(|previous| {
                !previous.confirmable
                    && previous.server == pending.server
                    && previous.token() == pending.token()
            })
        }) {
            // A NON notification has no ACK to retire it. Retain only the newest message
            // per observation so an immediate RST can still cancel that observation.
            *slot = None;
        }
        let slot = self
            .notifications
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(Error::CapacityExceeded)?;
        *slot = Some(pending);

        // `read` above already produced the payload, so encode this first transmission
        // directly. Retransmissions call `render_notification` and re-read the same path.
        let split = out.len() - out.len() / SCRATCH_DIVISOR;
        let (head, scratch) = out.split_at_mut(split);
        let ty = if pending.confirmable {
            Type::Con
        } else {
            Type::Non
        };
        let mut encoder = Encoder::new(head, ty, codes::CONTENT.as_u8(), id, pending.token())?;
        encoder.option_uint(option::OBSERVE, sequence)?;
        encoder.option_uint(option::CONTENT_FORMAT, format.id() as u32)?;
        encoder.payload(&scratch[..payload_len])?;
        let len = encoder.finish();
        let mut index = 0usize;
        loop {
            let path = if observation.composite {
                self.client
                    .composite_path_at(observation.server, observation.token(), index)
            } else {
                (index == 0).then_some(observation.path)
            };
            let Some(path) = path else {
                break;
            };
            let value = self.numeric_value(path);
            let pmax = self
                .attributes
                .effective(observation.server, path)
                .effective_pmax();
            if let Some(stored) =
                self.client
                    .observation_path_mut(observation.server, observation.token(), path)
            {
                stored.last_sent_at = Some(now);
                stored.last_sample = value;
                stored.last_sent_value = value;
                stored.due_at = pmax.map(|seconds| now + seconds as Millis * 1_000);
            }
            index += 1;
        }
        self.mark_queue_activity(now, pending.server);
        Ok(Emit {
            destination: Destination::Server(pending.server),
            binding: self.current_binding(pending.server).unwrap_or(Binding::Udp),
            bytes: &head[..len],
        })
    }
}
