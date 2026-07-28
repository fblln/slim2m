//! Device Management & Service Enablement: dispatch, authorize, and the operations.

use super::*;

impl<'a, 'o: 'a, const S: usize, const O: usize, A: AccessControl, const T: usize>
    Endpoint<'a, 'o, S, O, A, T>
{
    /// Execute the request against the data model, rendering any payload into the scratch
    /// half of `out`. Returns the response code and the payload length in scratch.
    pub(super) fn dispatch(
        &mut self,
        now: Millis,
        server: ServerId,
        message: &Message<'_>,
        out: &mut [u8],
    ) -> Answer {
        let path = match self.request_path(message) {
            Ok(path) => path,
            // A non-numeric path is not a data-model path. The client exposes no such
            // resources, so this is 4.04 rather than a parse failure.
            Err(_) => return Answer::empty(codes::NOT_FOUND, ContentFormat::PlainText),
        };

        match message.code {
            method::GET
                if message.option_uint(option::ACCEPT)
                    == Some(ContentFormat::LinkFormat.id() as u32) =>
            {
                match self.discover(server, path, out) {
                    Ok(len) => Answer::content(len, ContentFormat::LinkFormat),
                    Err(error) => Answer::empty(
                        error_for(Operation::Discover, error),
                        ContentFormat::LinkFormat,
                    ),
                }
            }
            method::GET => self.read(server, path, message, out),
            method::FETCH
                if path == Path::ROOT && message.option_uint(option::OBSERVE) == Some(1) =>
            {
                let code = match self.cancel_observation_composite(server, message) {
                    Ok(()) => codes::CONTENT,
                    Err(error) => error_for(Operation::Read, error),
                };
                Answer::empty(code, ContentFormat::PlainText)
            }
            method::FETCH if path == Path::ROOT => self.read_composite(server, message, out),
            method::IPATCH if path == Path::ROOT => {
                let code = match self.write_composite(server, message) {
                    Ok(()) => codes::CHANGED,
                    Err(error) => error_for(Operation::Write, error),
                };
                Answer::empty(code, ContentFormat::PlainText)
            }
            method::PUT
                if message.option(option::URI_QUERY).is_some() && message.payload.is_empty() =>
            {
                let code = match self.write_attributes(server, path, message) {
                    Ok(()) => codes::CHANGED,
                    Err(error) => error_for(Operation::WriteAttributes, error),
                };
                Answer::empty(code, ContentFormat::PlainText)
            }
            method::PUT => {
                let code = match self.write(server, path, message, true, Self::scratch(out)) {
                    Ok(()) => codes::CHANGED,
                    Err(error) => error_for(Operation::Write, error),
                };
                Answer::empty(code, ContentFormat::PlainText)
            }
            method::POST if path.depth() == 2 => {
                let code = match self.write(server, path, message, false, Self::scratch(out)) {
                    Ok(()) => codes::CHANGED,
                    Err(error) => error_for(Operation::Write, error),
                };
                Answer::empty(code, ContentFormat::PlainText)
            }
            method::POST if path.depth() == 1 => {
                let code = match self.create(server, path, message, Self::scratch(out)) {
                    Ok(location) => {
                        self.response_location = Some(location);
                        codes::CREATED
                    }
                    Err(error) => error_for(Operation::Create, error),
                };
                Answer::empty(code, ContentFormat::PlainText)
            }
            method::POST if path.depth() == 3 => {
                let code = match self.execute(now, server, path, message.payload) {
                    Ok(()) => codes::CHANGED,
                    Err(error) => error_for(Operation::Execute, error),
                };
                Answer::empty(code, ContentFormat::PlainText)
            }
            method::DELETE if path.depth() == 2 => {
                let code = match self.delete(server, path) {
                    Ok(()) => codes::DELETED,
                    Err(error) => error_for(Operation::Delete, error),
                };
                Answer::empty(code, ContentFormat::PlainText)
            }
            method::POST | method::DELETE | method::FETCH | method::IPATCH => {
                // Operations at unsupported depths and Write-Composite remain explicit.
                Answer::empty(codes::NOT_IMPLEMENTED, ContentFormat::PlainText)
            }
            _ => Answer::empty(codes::METHOD_NOT_ALLOWED, ContentFormat::PlainText),
        }
    }

    pub(super) fn alternate_prefix(&self) -> &'a str {
        self.alternate_path.unwrap_or("")
    }

    /// Remove the configured Alternate Path from Uri-Path options and decode the
    /// remaining numeric LwM2M path.
    pub(super) fn request_path(&self, message: &Message<'_>) -> Result<Path, Error> {
        let Some(prefix) = self.alternate_path else {
            return message.uri_path();
        };
        let mut expected = prefix.split('/').filter(|segment| !segment.is_empty());
        let mut path = Path::ROOT;
        for option in message.options() {
            let (number, value) = option?;
            if number != option::URI_PATH {
                continue;
            }
            if let Some(segment) = expected.next() {
                if value != segment.as_bytes() {
                    return Err(Error::NotFound);
                }
                continue;
            }
            let segment = core::str::from_utf8(value).map_err(|_| Error::Malformed)?;
            if segment.is_empty() || !segment.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(Error::Malformed);
            }
            path = path.child(segment.parse().map_err(|_| Error::Malformed)?)?;
        }
        if expected.next().is_some() {
            Err(Error::NotFound)
        } else {
            Ok(path)
        }
    }

    pub(super) fn authorize(
        &self,
        server: ServerId,
        path: Path,
        operation: Operation,
    ) -> Result<(), Error> {
        let object = path.object().ok_or(Error::NotFound)?;
        // The Security, OSCORE and COSE Objects are never exposed through the Device
        // Management interface, even in an otherwise access-control-disabled deployment.
        if matches!(object, 0 | 21 | 23) {
            return Err(Error::Unauthorized);
        }
        // Core §8.2.3 explicitly exempts object-level Discover and Write-Attributes.
        if path.depth() == 1
            && matches!(operation, Operation::Discover | Operation::WriteAttributes)
        {
            return Ok(());
        }
        let target = match (operation, path.instance()) {
            (Operation::Create, _) => Target::object(object),
            (_, Some(instance)) => Target::instance(object, instance),
            _ => Target::object(object),
        };
        if self.access.allows(server, target, operation) {
            Ok(())
        } else {
            Err(Error::Unauthorized)
        }
    }

    pub(super) fn discover(
        &self,
        server: ServerId,
        target: Path,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let object_id = target.object().ok_or(Error::NotFound)?;
        let object = self.client.object(object_id).ok_or(Error::NotFound)?;
        check_access(object, target, Operation::Discover)?;
        self.authorize(server, target, Operation::Discover)?;
        let mut links = LinkList::new(Self::scratch(out));
        let prefix = self.alternate_prefix();

        let mut push = |path: Path, dim: Option<u16>| {
            let attributes = self.attributes.get(server, path);
            links.push_annotated_prefixed(prefix, path, dim, attributes)
        };

        match target.depth() {
            1 => {
                push(target, None)?;
                for instance in instance_ids(object) {
                    let instance_path = target.child(instance)?;
                    push(instance_path, None)?;
                    for definition in object.resources() {
                        let resource = instance_path.child(definition.id)?;
                        let dim = if definition.multiple {
                            Some(
                                object
                                    .resource_instance_count(resource)
                                    .try_into()
                                    .map_err(|_| Error::CapacityExceeded)?,
                            )
                        } else {
                            None
                        };
                        push(resource, dim)?;
                    }
                }
            }
            2 => {
                push(target, None)?;
                for definition in object.resources() {
                    let resource = target.child(definition.id)?;
                    let dim = if definition.multiple {
                        Some(
                            object
                                .resource_instance_count(resource)
                                .try_into()
                                .map_err(|_| Error::CapacityExceeded)?,
                        )
                    } else {
                        None
                    };
                    push(resource, dim)?;
                }
            }
            3 => {
                let definition = object
                    .resources()
                    .iter()
                    .find(|definition| definition.id == target.resource().unwrap_or(0))
                    .ok_or(Error::NotFound)?;
                let dim = if definition.multiple {
                    Some(
                        object
                            .resource_instance_count(target)
                            .try_into()
                            .map_err(|_| Error::CapacityExceeded)?,
                    )
                } else {
                    None
                };
                push(target, dim)?;
            }
            4 => push(target, None)?,
            _ => return Err(Error::Malformed),
        }
        Ok(links.finish())
    }

    pub(super) fn create(
        &mut self,
        server: ServerId,
        target: Path,
        message: &Message<'_>,
        scratch: &mut [u8],
    ) -> Result<Path, Error> {
        #[cfg(not(feature = "json"))]
        let _ = scratch;
        let object_id = target.object().ok_or(Error::NotFound)?;
        let object = self.client.object(object_id).ok_or(Error::NotFound)?;
        check_access(object, target, Operation::Create)?;
        self.authorize(server, target, Operation::Create)?;

        let mut requested = None;
        let format = message
            .option_uint(option::CONTENT_FORMAT)
            .and_then(|id| u16::try_from(id).ok())
            .and_then(ContentFormat::from_id);
        if !message.payload.is_empty() {
            if format == Some(ContentFormat::Tlv) {
                let mut decoder = TlvDecoder::new(target, message.payload)?;
                while let Some(record) = decoder.next_record()? {
                    if record.path.object() != Some(object_id) || record.path.depth() < 3 {
                        return Err(Error::Malformed);
                    }
                    let instance = record.path.instance().ok_or(Error::Malformed)?;
                    if requested.is_some_and(|current| current != instance) {
                        return Err(Error::Malformed);
                    }
                    requested = Some(instance);
                    let definition = object
                        .resources()
                        .iter()
                        .find(|definition| definition.id == record.path.resource().unwrap_or(0))
                        .ok_or(Error::NotFound)?;
                    if !definition.access.write {
                        return Err(Error::NotAllowed);
                    }
                    record.value_as(definition.ty)?;
                }
                decoder.finish()?;
            } else if !matches!(
                format,
                Some(ContentFormat::SenmlCbor | ContentFormat::SenmlJson)
            ) {
                return Err(Error::UnsupportedFormat);
            }
            #[cfg(feature = "json")]
            if format == Some(ContentFormat::SenmlJson) {
                let mut decoder =
                    JsonDecoder::new_prefixed(message.payload, self.alternate_prefix())?;
                while let Some(record) = decoder.next_record(scratch)? {
                    if !target.contains(&record.path) || record.path.depth() < 3 {
                        return Err(Error::Malformed);
                    }
                    let instance = record.path.instance().ok_or(Error::Malformed)?;
                    if requested.is_some_and(|current| current != instance) {
                        return Err(Error::Malformed);
                    }
                    requested = Some(instance);
                    let definition = object
                        .resources()
                        .iter()
                        .find(|definition| definition.id == record.path.resource().unwrap_or(0))
                        .ok_or(Error::NotFound)?;
                    if !definition.access.write {
                        return Err(Error::NotAllowed);
                    }
                    record.value_as(definition.ty)?;
                }
                decoder.finish()?;
            }
            #[cfg(not(feature = "json"))]
            if format == Some(ContentFormat::SenmlJson) {
                return Err(Error::UnsupportedFormat);
            }
            #[cfg(feature = "cbor")]
            if format == Some(ContentFormat::SenmlCbor) {
                let mut decoder =
                    SenmlDecoder::new_prefixed(message.payload, self.alternate_prefix())?;
                while let Some(record) = decoder.next_record()? {
                    if record.path.object() != Some(object_id) || record.path.depth() < 3 {
                        return Err(Error::Malformed);
                    }
                    let instance = record.path.instance().ok_or(Error::Malformed)?;
                    if requested.is_some_and(|current| current != instance) {
                        return Err(Error::Malformed);
                    }
                    requested = Some(instance);
                    let definition = object
                        .resources()
                        .iter()
                        .find(|definition| definition.id == record.path.resource().unwrap_or(0))
                        .ok_or(Error::NotFound)?;
                    if !definition.access.write {
                        return Err(Error::NotAllowed);
                    }
                    record.value_as(definition.ty)?;
                }
                decoder.finish()?;
            }
            #[cfg(not(feature = "cbor"))]
            if format == Some(ContentFormat::SenmlCbor) {
                return Err(Error::UnsupportedFormat);
            }
        }

        let instance = self
            .client
            .object_mut(object_id)
            .ok_or(Error::NotFound)?
            .create(requested)?;
        let location = Path::from_ids(&[object_id, instance])?;

        if !message.payload.is_empty() && format == Some(ContentFormat::Tlv) {
            let mut decoder = TlvDecoder::new(target, message.payload)?;
            while let Some(record) = decoder.next_record()? {
                if record.path.instance() != Some(instance) {
                    if let Some(object) = self.client.object_mut(object_id) {
                        let _ = object.delete(instance);
                    }
                    return Err(Error::Malformed);
                }
                let definition =
                    self.client
                        .object(object_id)
                        .and_then(|object| {
                            object.resources().iter().find(|definition| {
                                definition.id == record.path.resource().unwrap_or(0)
                            })
                        })
                        .copied()
                        .ok_or(Error::NotFound)?;
                let value = record.value_as(definition.ty)?;
                if let Err(error) = self
                    .client
                    .object_mut(object_id)
                    .ok_or(Error::NotFound)?
                    .write(record.path, value)
                {
                    if let Some(object) = self.client.object_mut(object_id) {
                        let _ = object.delete(instance);
                    }
                    return Err(error);
                }
            }
            decoder.finish()?;
        }
        #[cfg(feature = "cbor")]
        if !message.payload.is_empty() && format == Some(ContentFormat::SenmlCbor) {
            let mut decoder = SenmlDecoder::new_prefixed(message.payload, self.alternate_prefix())?;
            while let Some(record) = decoder.next_record()? {
                if record.path.instance() != Some(instance) {
                    if let Some(object) = self.client.object_mut(object_id) {
                        let _ = object.delete(instance);
                    }
                    return Err(Error::Malformed);
                }
                let definition =
                    self.client
                        .object(object_id)
                        .and_then(|object| {
                            object.resources().iter().find(|definition| {
                                definition.id == record.path.resource().unwrap_or(0)
                            })
                        })
                        .copied()
                        .ok_or(Error::NotFound)?;
                let value = record.value_as(definition.ty)?;
                if let Err(error) = self
                    .client
                    .object_mut(object_id)
                    .ok_or(Error::NotFound)?
                    .write(record.path, value)
                {
                    if let Some(object) = self.client.object_mut(object_id) {
                        let _ = object.delete(instance);
                    }
                    return Err(error);
                }
            }
            decoder.finish()?;
        }
        #[cfg(feature = "json")]
        if !message.payload.is_empty() && format == Some(ContentFormat::SenmlJson) {
            let mut decoder = JsonDecoder::new_prefixed(message.payload, self.alternate_prefix())?;
            while let Some(record) = decoder.next_record(scratch)? {
                if !target.contains(&record.path) || record.path.instance() != Some(instance) {
                    if let Some(object) = self.client.object_mut(object_id) {
                        let _ = object.delete(instance);
                    }
                    return Err(Error::Malformed);
                }
                let definition =
                    self.client
                        .object(object_id)
                        .and_then(|object| {
                            object.resources().iter().find(|definition| {
                                definition.id == record.path.resource().unwrap_or(0)
                            })
                        })
                        .copied()
                        .ok_or(Error::NotFound)?;
                let value = record.value_as(definition.ty)?;
                if let Err(error) = self
                    .client
                    .object_mut(object_id)
                    .ok_or(Error::NotFound)?
                    .write(record.path, value)
                {
                    if let Some(object) = self.client.object_mut(object_id) {
                        let _ = object.delete(instance);
                    }
                    return Err(error);
                }
            }
            decoder.finish()?;
        }
        if let Err(error) = self
            .access
            .created(Target::instance(object_id, instance), server)
        {
            if let Some(object) = self.client.object_mut(object_id) {
                let _ = object.delete(instance);
            }
            return Err(error);
        }
        Ok(location)
    }

    pub(super) fn delete(&mut self, server: ServerId, path: Path) -> Result<(), Error> {
        let object_id = path.object().ok_or(Error::NotFound)?;
        let object = self.client.object(object_id).ok_or(Error::NotFound)?;
        check_access(object, path, Operation::Delete)?;
        self.authorize(server, path, Operation::Delete)?;
        self.client
            .object_mut(object_id)
            .ok_or(Error::NotFound)?
            .delete(path.instance().ok_or(Error::Malformed)?)?;
        self.attributes.forget_subtree(path);
        self.client.forget_observations_below(path);
        self.access.forget(Target::instance(
            object_id,
            path.instance().ok_or(Error::Malformed)?,
        ));
        Ok(())
    }

    pub(super) fn execute(
        &mut self,
        now: Millis,
        server: ServerId,
        path: Path,
        payload: &[u8],
    ) -> Result<(), Error> {
        let object_id = path.object().ok_or(Error::NotFound)?;
        let object = self.client.object(object_id).ok_or(Error::NotFound)?;
        check_access(object, path, Operation::Execute)?;
        self.authorize(server, path, Operation::Execute)?;
        // Validate before application dispatch so every object gets the same Core §6.3.5
        // grammar and a malformed argument list can never partially execute.
        let text = core::str::from_utf8(payload).map_err(|_| Error::Malformed)?;
        let arguments = Arguments::parse(text)?;
        if object_id == 1
            && path.resource() == Some(9)
            && !self.client.policy().have_bootstrap_server_account
        {
            return Err(Error::NotAllowed);
        }
        if object_id == 1 && path.resource() == Some(8) {
            let requested = arguments.iter().find_map(|(_, value)| {
                let value = value?;
                (value.len() == 1)
                    .then(|| Binding::from_byte(value.as_bytes()[0]))
                    .flatten()
            });
            if let Some(binding) = requested {
                if self.override_is_supported(server, binding)?
                    && self.current_binding(server) != Some(binding)
                {
                    self.find_mut(server)
                        .ok_or(Error::NotFound)?
                        .pending_binding = Some(binding);
                }
            }
        }
        self.client
            .object_mut(object_id)
            .ok_or(Error::NotFound)?
            .execute(path, payload)?;
        if object_id == 1 && path.resource() == Some(8) {
            self.find_mut(server)
                .ok_or(Error::NotFound)?
                .update_triggered = true;
        }
        if object_id == 1 && path.resource() == Some(9) {
            let step = self.client.handle(now, server, Input::BootstrapRequested);
            let registration = self.find_mut(server).ok_or(Error::NotFound)?;
            registration.wake_at = step.wake_at;
            registration.pending_action = Some(step.action);
        }
        Ok(())
    }

    pub(super) fn write(
        &mut self,
        server: ServerId,
        path: Path,
        message: &Message<'_>,
        replace: bool,
        scratch: &mut [u8],
    ) -> Result<(), Error> {
        let object_id = path.object().ok_or(Error::NotFound)?;
        let object = self.client.object(object_id).ok_or(Error::NotFound)?;
        let definition = check_access(object, path, Operation::Write)?;
        self.authorize(server, path, Operation::Write)?;
        let format = match message.option_uint(option::CONTENT_FORMAT) {
            None | Some(0) => ContentFormat::PlainText,
            Some(id) => u16::try_from(id)
                .ok()
                .and_then(ContentFormat::from_id)
                .ok_or(Error::UnsupportedFormat)?,
        };

        if path.depth() >= 3
            && !matches!(
                format,
                ContentFormat::SenmlCbor
                    | ContentFormat::SenmlJson
                    | ContentFormat::Lwm2mCbor
                    | ContentFormat::Tlv
            )
        {
            let definition = definition.ok_or(Error::NotFound)?;
            if definition.multiple && path.resource_instance().is_none() {
                return Err(Error::UnsupportedFormat);
            }
            let value = match format {
                ContentFormat::PlainText => {
                    let text =
                        core::str::from_utf8(message.payload).map_err(|_| Error::Malformed)?;
                    parse_plain_text(text, definition.ty)?
                }
                ContentFormat::Opaque if definition.ty == crate::model::DataType::Opaque => {
                    ResourceValue::Opaque(message.payload)
                }
                #[cfg(feature = "cbor")]
                ContentFormat::Cbor => crate::cbor_value::decode(message.payload, definition.ty)?,
                _ => return Err(Error::UnsupportedFormat),
            };
            self.client
                .object_mut(object_id)
                .ok_or(Error::NotFound)?
                .write(path, value)?;
            return self.after_write(server, path);
        }

        if format == ContentFormat::Tlv {
            let mut decoder = TlvDecoder::new(path, message.payload)?;
            while let Some(record) = decoder.next_record()? {
                let record_object = record.path.object().ok_or(Error::Malformed)?;
                let object = self.client.object(record_object).ok_or(Error::NotFound)?;
                let definition =
                    check_access(object, record.path, Operation::Write)?.ok_or(Error::Malformed)?;
                record.value_as(definition.ty)?;
            }
            decoder.finish()?;
            if replace && path.depth() == 2 {
                self.client
                    .object_mut(object_id)
                    .ok_or(Error::NotFound)?
                    .reset(path.instance().ok_or(Error::Malformed)?)?;
            }
            let mut decoder = TlvDecoder::new(path, message.payload)?;
            while let Some(record) = decoder.next_record()? {
                let record_object = record.path.object().ok_or(Error::Malformed)?;
                let definition = self
                    .client
                    .object(record_object)
                    .and_then(|object| {
                        object.resources().iter().find(|definition| {
                            definition.id == record.path.resource().unwrap_or(u16::MAX)
                        })
                    })
                    .copied()
                    .ok_or(Error::NotFound)?;
                let value = record.value_as(definition.ty)?;
                self.client
                    .object_mut(record_object)
                    .ok_or(Error::NotFound)?
                    .write(record.path, value)?;
                self.after_write(server, record.path)?;
            }
            return decoder.finish();
        }

        #[cfg(feature = "json")]
        if format == ContentFormat::SenmlJson {
            let mut decoder = JsonDecoder::new_prefixed(message.payload, self.alternate_prefix())?;
            while let Some(record) = decoder.next_record(scratch)? {
                if !path.contains(&record.path) {
                    return Err(Error::Malformed);
                }
                let record_object = record.path.object().ok_or(Error::Malformed)?;
                let object = self.client.object(record_object).ok_or(Error::NotFound)?;
                let definition =
                    check_access(object, record.path, Operation::Write)?.ok_or(Error::Malformed)?;
                record.value_as(definition.ty)?;
            }
            decoder.finish()?;
            if replace && path.depth() == 2 {
                self.client
                    .object_mut(object_id)
                    .ok_or(Error::NotFound)?
                    .reset(path.instance().ok_or(Error::Malformed)?)?;
            }
            let mut decoder = JsonDecoder::new_prefixed(message.payload, self.alternate_prefix())?;
            while let Some(record) = decoder.next_record(scratch)? {
                if !path.contains(&record.path) {
                    return Err(Error::Malformed);
                }
                let record_object = record.path.object().ok_or(Error::Malformed)?;
                let definition = self
                    .client
                    .object(record_object)
                    .and_then(|object| {
                        object.resources().iter().find(|definition| {
                            definition.id == record.path.resource().unwrap_or(u16::MAX)
                        })
                    })
                    .copied()
                    .ok_or(Error::NotFound)?;
                let value = record.value_as(definition.ty)?;
                self.client
                    .object_mut(record_object)
                    .ok_or(Error::NotFound)?
                    .write(record.path, value)?;
                self.after_write(server, record.path)?;
            }
            return decoder.finish();
        }
        #[cfg(not(feature = "json"))]
        let _ = scratch;

        #[cfg(feature = "cbor")]
        {
            if format == ContentFormat::Lwm2mCbor {
                self.validate_lwm2m_write(path, message.payload)?;
                if replace && path.depth() == 2 {
                    self.client
                        .object_mut(object_id)
                        .ok_or(Error::NotFound)?
                        .reset(path.instance().ok_or(Error::Malformed)?)?;
                }
                let mut decoder = crate::lwm2m_cbor::MapDecoder::new(message.payload)?;
                while let Some(record) = decoder.next_record()? {
                    let record_object = record.path.object().ok_or(Error::Malformed)?;
                    let definition = self
                        .client
                        .object(record_object)
                        .and_then(|object| {
                            object.resources().iter().find(|definition| {
                                definition.id == record.path.resource().unwrap_or(0)
                            })
                        })
                        .copied()
                        .ok_or(Error::NotFound)?;
                    let value = record.value_as(definition.ty)?;
                    self.client
                        .object_mut(record_object)
                        .ok_or(Error::NotFound)?
                        .write(record.path, value)?;
                    self.after_write(server, record.path)?;
                }
                return decoder.finish();
            }
            if format != ContentFormat::SenmlCbor {
                return Err(Error::UnsupportedFormat);
            }
            self.validate_senml_write(path, message.payload)?;
            if replace && path.depth() == 2 {
                self.client
                    .object_mut(object_id)
                    .ok_or(Error::NotFound)?
                    .reset(path.instance().ok_or(Error::Malformed)?)?;
            }
            let mut decoder = SenmlDecoder::new_prefixed(message.payload, self.alternate_prefix())?;
            while let Some(record) = decoder.next_record()? {
                let object = self
                    .client
                    .object(record.path.object().ok_or(Error::Malformed)?)
                    .ok_or(Error::NotFound)?;
                let definition =
                    check_access(object, record.path, Operation::Write)?.ok_or(Error::Malformed)?;
                let value = record.value_as(definition.ty)?;
                self.client
                    .object_mut(object_id)
                    .ok_or(Error::NotFound)?
                    .write(record.path, value)?;
                self.after_write(server, record.path)?;
            }
            decoder.finish()
        }
        #[cfg(not(feature = "cbor"))]
        {
            let _ = replace;
            Err(Error::UnsupportedFormat)
        }
    }

    pub(super) fn after_write(&mut self, server: ServerId, path: Path) -> Result<(), Error> {
        if path.object() != Some(1) || path.resource() != Some(1) {
            return Ok(());
        }
        let lifetime = match self.client.object(1).ok_or(Error::NotFound)?.read(path)? {
            ResourceValue::Int(value) if value > 0 && value <= u32::MAX as i64 => value as u32,
            _ => return Err(Error::Malformed),
        };
        self.set_lifetime(server, lifetime)
    }

    #[cfg(feature = "cbor")]
    pub(super) fn validate_senml_write(&self, target: Path, payload: &[u8]) -> Result<(), Error> {
        let mut decoder = SenmlDecoder::new_prefixed(payload, self.alternate_prefix())?;
        while let Some(record) = decoder.next_record()? {
            if !target.contains(&record.path) {
                return Err(Error::Malformed);
            }
            let object = self
                .client
                .object(record.path.object().ok_or(Error::Malformed)?)
                .ok_or(Error::NotFound)?;
            let definition =
                check_access(object, record.path, Operation::Write)?.ok_or(Error::Malformed)?;
            record.value_as(definition.ty)?;
        }
        decoder.finish()
    }

    #[cfg(feature = "cbor")]
    pub(super) fn validate_lwm2m_write(&self, target: Path, payload: &[u8]) -> Result<(), Error> {
        let mut decoder = crate::lwm2m_cbor::MapDecoder::new(payload)?;
        while let Some(record) = decoder.next_record()? {
            if !target.contains(&record.path) {
                return Err(Error::Malformed);
            }
            let object = self
                .client
                .object(record.path.object().ok_or(Error::Malformed)?)
                .ok_or(Error::NotFound)?;
            let definition =
                check_access(object, record.path, Operation::Write)?.ok_or(Error::Malformed)?;
            record.value_as(definition.ty)?;
        }
        decoder.finish()
    }

    pub(super) fn write_attributes(
        &mut self,
        server: ServerId,
        path: Path,
        message: &Message<'_>,
    ) -> Result<(), Error> {
        let object_id = path.object().ok_or(Error::NotFound)?;
        let object = self.client.object(object_id).ok_or(Error::NotFound)?;
        check_access(object, path, Operation::WriteAttributes)?;
        self.authorize(server, path, Operation::WriteAttributes)?;

        let mut attributes = self
            .attributes
            .get(server, path)
            .copied()
            .unwrap_or_default();
        for option in message.options() {
            let (number, value) = option?;
            if number != option::URI_QUERY {
                continue;
            }
            let field = core::str::from_utf8(value).map_err(|_| Error::Malformed)?;
            match field.split_once('=') {
                Some((name, value)) => attributes.set(name, Some(value))?,
                None => attributes.set(field, None)?,
            }
        }
        // `AttrTable::set` validates the complete candidate before mutating storage, so an
        // inconsistent multi-field request leaves the previous set intact.
        self.attributes.set(server, path, attributes)
    }
}
