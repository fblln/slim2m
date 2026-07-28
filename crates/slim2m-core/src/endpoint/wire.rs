//! Message construction: act/build, block-wise framing, responses and rendering.

use super::*;

impl<'a, 'o: 'a, const S: usize, const O: usize, A: AccessControl, const T: usize>
    Endpoint<'a, 'o, S, O, A, T>
{
    // -- building ----------------------------------------------------------

    pub(super) fn act<'b>(
        &mut self,
        now: Millis,
        server: ServerId,
        action: Action,
        out: &'b mut [u8],
        rng: &mut impl Rng,
    ) -> Result<Option<Emit<'b>>, Error> {
        match action {
            Action::StartBootstrap
            | Action::SendRegister
            | Action::SendUpdate
            | Action::SendDeregister => self.build(now, server, action, None, out, rng),
            // Nothing, ReportRegistered and ReportFailed are for the application to
            // observe through `state()`; none puts bytes on the wire.
            _ => Ok(None),
        }
    }

    pub(super) fn build<'b>(
        &mut self,
        now: Millis,
        server: ServerId,
        action: Action,
        reuse_id: Option<u16>,
        out: &'b mut [u8],
        rng: &mut impl Rng,
    ) -> Result<Option<Emit<'b>>, Error> {
        let id = match reuse_id {
            Some(id) => id,
            None => self.take_message_id(),
        };
        let location = self
            .find(server)
            .map(|reg| reg.location)
            .unwrap_or(Location::EMPTY);
        let queue_mode = self.client.policy().queue_mode;
        let lifetime = self.client.lifetime_s(server);
        let version = self
            .find(server)
            .map_or(self.default_version, |registration| registration.version);
        let update_includes_objects = action == Action::SendUpdate
            && if reuse_id.is_some() {
                self.find(server)
                    .is_some_and(|registration| registration.update_includes_objects)
            } else {
                self.find(server)
                    .is_some_and(|registration| registration.object_list_dirty)
            };
        let update_triggered = action == Action::SendUpdate
            && self
                .find(server)
                .is_some_and(|registration| registration.update_triggered);

        let out_len = out.len();
        let split = out_len - out_len / SCRATCH_DIVISOR;
        let (head, scratch) = out.split_at_mut(split);
        let token = self
            .find(server)
            .and_then(|registration| registration.block1)
            .filter(|block1| block1.action == action)
            .map_or_else(|| id.to_be_bytes(), |block1| block1.token);

        let code = match action {
            Action::SendDeregister => method::DELETE,
            Action::StartBootstrap if self.bootstrap_pack_request => method::GET,
            _ => method::POST,
        };
        let mut encoder = Encoder::new(head, Type::Con, code, id, &token)?;

        match action {
            Action::StartBootstrap => {
                encoder.option_str(
                    option::URI_PATH,
                    if self.bootstrap_pack_request {
                        "bspack"
                    } else {
                        "bs"
                    },
                )?;
                let mut query = Writer::new(scratch);
                query.push_str("ep=")?;
                query.push_str(self.endpoint_name)?;
                let query = core::str::from_utf8(query.as_bytes()).map_err(|_| Error::Malformed)?;
                encoder.option_str(option::URI_QUERY, query)?;
                if self.bootstrap_pack_request {
                    let security = self.client.object(0).ok_or(Error::NotFound)?;
                    let mut accounts = Writer::new(scratch);
                    accounts.push_str("acc=")?;
                    let mut first = true;
                    for instance in instance_ids(security) {
                        if security.read(Path::from_ids(&[0, instance, 1])?)
                            != Ok(ResourceValue::Bool(true))
                        {
                            continue;
                        }
                        if !first {
                            accounts.push(b',')?;
                        }
                        first = false;
                        accounts.push_str("</0/")?;
                        accounts.push_u64(instance as u64)?;
                        accounts.push(b'>')?;
                    }
                    if !first {
                        let accounts = core::str::from_utf8(accounts.as_bytes())
                            .map_err(|_| Error::Malformed)?;
                        encoder.option_str(option::URI_QUERY, accounts)?;
                    }
                    encoder.option_uint(option::ACCEPT, ContentFormat::SenmlCbor.id() as u32)?;
                }
            }
            Action::SendRegister => {
                encoder.option_str(option::URI_PATH, "rd")?;
                let mut params = RegisterParams::new(self.endpoint_name);
                params.lifetime_s = lifetime;
                params.queue_mode = queue_mode;
                params.version = version;
                params.binding = self.current_binding(server).unwrap_or(Binding::Udp);
                params.profile_id = (version == Version::V1_2)
                    .then_some(self.profile_id)
                    .flatten();
                // Render the query once, then emit each `&`-separated field as its own
                // Uri-Query option — RFC 7252 §6.4 gives one argument per option.
                let mut query = Writer::new(scratch);
                write_register_query(&params, &mut query)?;
                let query_len = query.len();
                let (query_bytes, payload_scratch) = scratch.split_at_mut(query_len);
                let query = core::str::from_utf8(query_bytes).map_err(|_| Error::Malformed)?;
                // Content-Format (12) before Uri-Query (15): delta coding cannot step
                // backwards, so option order is a correctness requirement, not a style.
                encoder.option_uint(
                    option::CONTENT_FORMAT,
                    ContentFormat::LinkFormat.id() as u32,
                )?;
                for field in query.split('&') {
                    encoder.option_str(option::URI_QUERY, field)?;
                }
                let payload_len = self.write_object_list(payload_scratch)?;
                if let Some((block, start, end)) =
                    self.prepare_outbound_block1(server, action, id, payload_len, out_len)
                {
                    encoder.option_uint(option::BLOCK1, block.encode()?)?;
                    encoder.option_uint(
                        option::SIZE1,
                        u32::try_from(payload_len).map_err(|_| Error::CapacityExceeded)?,
                    )?;
                    encoder.payload(&payload_scratch[start..end])?;
                } else {
                    encoder.payload(&payload_scratch[..payload_len])?;
                }
            }
            Action::SendUpdate | Action::SendDeregister => {
                if !location.is_set() {
                    // Nowhere to send it. The lifecycle must go back to Register.
                    return Err(Error::NotFound);
                }
                for segment in location.as_str().split('/') {
                    encoder.option_str(option::URI_PATH, segment)?;
                }
                if update_includes_objects {
                    encoder.option_uint(
                        option::CONTENT_FORMAT,
                        ContentFormat::LinkFormat.id() as u32,
                    )?;
                }
                if update_triggered {
                    let mut query_bytes = [0u8; 16];
                    let mut query = Writer::new(&mut query_bytes);
                    query.push_str("lt=")?;
                    query.push_u64(lifetime.unwrap_or(300) as u64)?;
                    let query =
                        core::str::from_utf8(query.as_bytes()).map_err(|_| Error::Malformed)?;
                    encoder.option_str(option::URI_QUERY, query)?;
                }
                if update_includes_objects {
                    let payload_len = self.write_object_list(scratch)?;
                    if let Some((block, start, end)) =
                        self.prepare_outbound_block1(server, action, id, payload_len, out_len)
                    {
                        encoder.option_uint(option::BLOCK1, block.encode()?)?;
                        encoder.option_uint(
                            option::SIZE1,
                            u32::try_from(payload_len).map_err(|_| Error::CapacityExceeded)?,
                        )?;
                        encoder.payload(&scratch[start..end])?;
                    } else {
                        encoder.payload(&scratch[..payload_len])?;
                    }
                }
            }
            _ => return Ok(None),
        }

        let len = encoder.finish();
        if reuse_id.is_none() {
            self.retransmit.track(id, now, rng)?;
        }
        self.set_in_flight(server, id, action);
        if action == Action::SendUpdate {
            if let Some(registration) = self.find_mut(server) {
                registration.update_includes_objects = update_includes_objects;
                if reuse_id.is_none() {
                    registration.object_list_dirty = false;
                    registration.update_triggered = false;
                }
            }
        }
        if action != Action::StartBootstrap {
            self.mark_queue_activity(now, server);
        }
        Ok(Some(Emit {
            destination: if action == Action::StartBootstrap {
                Destination::Bootstrap
            } else {
                Destination::Server(server)
            },
            binding: self.current_binding(server).unwrap_or(Binding::Udp),
            bytes: &head[..len],
        }))
    }

    pub(super) fn prepare_outbound_block1(
        &mut self,
        server: ServerId,
        action: Action,
        id: u16,
        total: usize,
        out_len: usize,
    ) -> Option<(Block, usize, usize)> {
        let max_szx = response_block_szx(out_len);
        let max_size = 1usize << (max_szx + 4);
        let existing = self
            .find(server)
            .and_then(|registration| registration.block1)
            .filter(|block1| block1.action == action);
        if existing.is_none() && total <= max_size {
            return None;
        }
        let mut state = existing.unwrap_or(OutboundBlock1 {
            action,
            token: id.to_be_bytes(),
            offset: 0,
            total,
            last_len: 0,
            szx: max_szx,
        });
        if state.total != total || state.offset >= total {
            if let Some(registration) = self.find_mut(server) {
                registration.block1 = None;
            }
            return None;
        }
        let size = 1usize << (state.szx + 4);
        let end = state.offset.saturating_add(size).min(total);
        state.last_len = end - state.offset;
        let block = Block {
            number: (state.offset / size) as u32,
            more: end < total,
            szx: state.szx,
        };
        let start = state.offset;
        if let Some(registration) = self.find_mut(server) {
            registration.block1 = Some(state);
        }
        Some((block, start, end))
    }

    /// Serialise the object list for the Register payload, from the live data model.
    ///
    /// Generated rather than configured: Core §6.2.1 requires it to describe what the
    /// client actually has, and a hard-coded list goes stale the moment an instance is
    /// created.
    pub(super) fn write_object_list(&self, scratch: &mut [u8]) -> Result<usize, Error> {
        let mut list = LinkList::new(scratch);
        let prefix = self.alternate_prefix();
        list.push_root_at(prefix)?;
        for object in self.client.objects() {
            let id = object.id();
            // Security (/0) is never reported: Core §6.2.1 excludes it from the object
            // list, and its credentials are not the server's business.
            if id == 0 {
                continue;
            }
            let version = object.version();
            if object.instance_count() == 0 || version != crate::model::ObjectVersion::V1_0 {
                list.push_object_prefixed(
                    prefix,
                    Path::from_ids(&[id])?,
                    (version != crate::model::ObjectVersion::V1_0)
                        .then_some((version.major, version.minor)),
                )?;
            }
            for instance in instance_ids(object) {
                list.push_prefixed(prefix, Path::from_ids(&[id, instance])?)?;
            }
        }
        Ok(list.finish())
    }

    /// Build a response, taking any payload from the scratch half of `out` where
    /// [`Endpoint::dispatch`] left it.
    pub(super) fn respond<'b>(
        &self,
        server: ServerId,
        request: &Message<'_>,
        code: Code,
        body: ResponseBody,
        out: &'b mut [u8],
    ) -> Result<Emit<'b>, Error> {
        self.respond_to(
            Destination::Server(server),
            self.current_binding(server).unwrap_or(Binding::Udp),
            request,
            code,
            body,
            out,
        )
    }

    pub(super) fn respond_bootstrap<'b>(
        &self,
        binding: Binding,
        request: &Message<'_>,
        code: Code,
        body: ResponseBody,
        out: &'b mut [u8],
    ) -> Result<Emit<'b>, Error> {
        self.respond_to(Destination::Bootstrap, binding, request, code, body, out)
    }

    pub(super) fn respond_to<'b>(
        &self,
        destination: Destination,
        binding: Binding,
        request: &Message<'_>,
        code: Code,
        body: ResponseBody,
        out: &'b mut [u8],
    ) -> Result<Emit<'b>, Error> {
        let split = out.len() - out.len() / SCRATCH_DIVISOR;
        let (head, scratch) = out.split_at_mut(split);
        let mut encoder = Encoder::respond(head, request, code, 0)?;
        if let Some(sequence) = body.observe {
            encoder.option_uint(option::OBSERVE, sequence)?;
        }
        if let Some(location) = body.location {
            if let Some(prefix) = self.alternate_path {
                for segment in prefix.split('/').filter(|segment| !segment.is_empty()) {
                    encoder.option_str(option::LOCATION_PATH, segment)?;
                }
            }
            for id in location.ids() {
                let mut text = [0u8; 5];
                let len = {
                    let mut writer = Writer::new(&mut text);
                    writer.push_u64(*id as u64)?;
                    writer.len()
                };
                let segment = core::str::from_utf8(&text[..len]).map_err(|_| Error::Malformed)?;
                encoder.option_str(option::LOCATION_PATH, segment)?;
            }
        }
        if body.len > 0 {
            encoder.option_uint(option::CONTENT_FORMAT, body.format.id() as u32)?;
        }
        if let Some(block2) = body.block2 {
            encoder.option_uint(option::BLOCK2, block2.encode()?)?;
        }
        if let Some(block1) = body.block1 {
            encoder.option_uint(option::BLOCK1, block1.encode()?)?;
        }
        if let Some(echo) = body.echo {
            encoder.option(option::ECHO, &echo.to_be_bytes())?;
        }
        if body.len > 0 {
            encoder.payload(&scratch[..body.len])?;
        }
        let len = encoder.finish();
        Ok(Emit {
            destination,
            binding,
            bytes: &head[..len],
        })
    }

    // -- bookkeeping -------------------------------------------------------

    pub(super) fn scratch(out: &mut [u8]) -> &mut [u8] {
        let split = out.len() - out.len() / SCRATCH_DIVISOR;
        &mut out[split..]
    }

    pub(super) fn render_notification<'b>(
        &self,
        notification: PendingNotification,
        out: &'b mut [u8],
    ) -> Result<Emit<'b>, Error> {
        let (payload_len, format) = if let Some(key) = notification.historical_key {
            let store = self
                .notification_store
                .as_deref()
                .ok_or(Error::ResourceUnavailable)?;
            let (_, len) = store.load(key, Self::scratch(out))?;
            (len, ContentFormat::SenmlCbor)
        } else if notification.composite {
            #[cfg(feature = "cbor")]
            {
                (
                    self.render_composite_observation(
                        notification.server,
                        notification.token(),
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
                notification.token(),
            )?;
            request.uri_path(notification.path)?;
            request.option_uint(option::ACCEPT, notification.format.id() as u32)?;
            let request_len = request.finish();
            let request = Message::decode(&request_buf[..request_len])?;
            let answer = self.read(notification.server, notification.path, &request, out);
            if answer.code != codes::CONTENT {
                return Err(Error::NotFound);
            }
            (answer.len, answer.format)
        };

        let split = out.len() - out.len() / SCRATCH_DIVISOR;
        let (head, scratch) = out.split_at_mut(split);
        let ty = if notification.confirmable {
            Type::Con
        } else {
            Type::Non
        };
        let mut encoder = Encoder::new(
            head,
            ty,
            codes::CONTENT.as_u8(),
            notification.id,
            notification.token(),
        )?;
        encoder.option_uint(option::OBSERVE, notification.sequence)?;
        encoder.option_uint(option::CONTENT_FORMAT, format.id() as u32)?;
        encoder.payload(&scratch[..payload_len])?;
        let len = encoder.finish();
        Ok(Emit {
            destination: Destination::Server(notification.server),
            binding: self
                .current_binding(notification.server)
                .unwrap_or(Binding::Udp),
            bytes: &head[..len],
        })
    }

    pub(super) fn send_muted(&self, server: ServerId) -> Result<bool, Error> {
        let Some(object) = self.client.object(1) else {
            return Ok(false);
        };
        for instance in instance_ids(object) {
            let short_id = Path::from_ids(&[1, instance, 0])?;
            let matches_server = match object.read(short_id) {
                Ok(ResourceValue::Int(value)) => value == server.get() as i64,
                Ok(ResourceValue::Uint(value)) => value == server.get() as u64,
                Err(Error::NotFound) => false,
                Ok(_) => return Err(Error::TypeMismatch),
                Err(error) => return Err(error),
            };
            if !matches_server {
                continue;
            }
            let mute = Path::from_ids(&[1, instance, 23])?;
            return match object.read(mute) {
                Ok(ResourceValue::Bool(muted)) => Ok(muted),
                Err(Error::NotFound) => Ok(false),
                Ok(_) => Err(Error::TypeMismatch),
                Err(error) => Err(error),
            };
        }
        Ok(false)
    }

    #[cfg(feature = "cbor")]
    pub(super) fn notification_storing_enabled(&self, server: ServerId) -> Result<bool, Error> {
        match self.read_server_resource(server, 6) {
            Some(ResourceValue::Bool(enabled)) => Ok(enabled),
            None => Ok(true),
            Some(_) => Err(Error::TypeMismatch),
        }
    }

    pub(super) fn render_send<'b>(
        &self,
        pending: PendingSend,
        out: &'b mut [u8],
    ) -> Result<Emit<'b>, Error> {
        #[cfg(feature = "cbor")]
        {
            let split = out.len() - out.len() / SCRATCH_DIVISOR;
            let (head, scratch) = out.split_at_mut(split);
            let mut count = 0u32;
            for (index, path) in pending.paths().iter().copied().enumerate() {
                if pending.is_duplicate(index) {
                    continue;
                }
                if self.send_value(pending.server, path).is_some() {
                    count = count.checked_add(1).ok_or(Error::CapacityExceeded)?;
                }
            }
            if count == 0 {
                return Err(Error::NotFound);
            }
            let mut senml = SenmlEncoder::new_prefixed(
                Path::ROOT,
                self.alternate_prefix(),
                None,
                count,
                scratch,
            )?;
            for (index, path) in pending.paths().iter().copied().enumerate() {
                if pending.is_duplicate(index) {
                    continue;
                }
                if let Some(value) = self.send_value(pending.server, path) {
                    senml.push(SenmlRecord {
                        path,
                        time: pending.time(index),
                        value,
                    })?;
                }
            }
            let payload_len = senml.finish()?;
            let token = pending.id.to_be_bytes();
            let mut encoder = Encoder::new(head, Type::Con, method::POST, pending.id, &token)?;
            encoder.option_str(option::URI_PATH, "dp")?;
            encoder.option_uint(option::CONTENT_FORMAT, ContentFormat::SenmlCbor.id() as u32)?;
            encoder.payload(&scratch[..payload_len])?;
            let len = encoder.finish();
            Ok(Emit {
                destination: Destination::Server(pending.server),
                binding: self.current_binding(pending.server).unwrap_or(Binding::Udp),
                bytes: &head[..len],
            })
        }
        #[cfg(not(feature = "cbor"))]
        {
            let _ = (pending.paths(), pending.times, out);
            Err(Error::UnsupportedFormat)
        }
    }

    #[cfg(feature = "cbor")]
    pub(super) fn send_value(&self, server: ServerId, path: Path) -> Option<ResourceValue<'_>> {
        if path.depth() < 3 {
            return None;
        }
        let object = self.client.object(path.object()?)?;
        check_access(object, path, Operation::Read).ok().flatten()?;
        self.authorize(server, path, Operation::Read).ok()?;
        object.read(path).ok()
    }

    pub(super) fn clear_notification(&mut self, id: u16) {
        if let Some(slot) = self
            .notifications
            .iter_mut()
            .find(|slot| slot.is_some_and(|notification| notification.id == id))
        {
            *slot = None;
        }
    }

    pub(super) fn cancel_notification_observation(&mut self, notification: PendingNotification) {
        if notification.composite {
            self.client
                .cancel_composite_by_token(notification.server, notification.token());
        } else {
            self.client
                .cancel_observe_for(notification.server, notification.token());
        }
    }
}
