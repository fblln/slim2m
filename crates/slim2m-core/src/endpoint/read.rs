//! Read and the composite operations, plus per-format record encoding.

use super::*;

impl<'a, 'o: 'a, const S: usize, const O: usize, A: AccessControl, const T: usize>
    Endpoint<'a, 'o, S, O, A, T>
{
    pub(super) fn read(
        &self,
        server: ServerId,
        path: Path,
        message: &Message<'_>,
        out: &mut [u8],
    ) -> Answer {
        let Some(object_id) = path.object() else {
            return Answer::empty(codes::NOT_FOUND, ContentFormat::PlainText);
        };
        let Some(object) = self.client.object(object_id) else {
            return Answer::empty(codes::NOT_FOUND, ContentFormat::PlainText);
        };
        let definition = match check_access(object, path, Operation::Read) {
            Ok(definition) => definition,
            Err(e) => {
                return Answer::empty(error_for(Operation::Read, e), ContentFormat::PlainText)
            }
        };
        if path.depth() >= 2 {
            if let Err(error) = self.authorize(server, path, Operation::Read) {
                return Answer::empty(error_for(Operation::Read, error), ContentFormat::PlainText);
            }
        }
        let multiple =
            path.depth() < 3 || (path.depth() == 3 && definition.is_some_and(|def| def.multiple));
        let preferred = match (
            message.option(option::ACCEPT),
            message.option_uint(option::ACCEPT),
        ) {
            (None, _) => None,
            (Some(_), Some(id)) if id <= u16::MAX as u32 => {
                match ContentFormat::from_id(id as u16) {
                    Some(format) => Some(format),
                    None => {
                        return Answer::empty(codes::NOT_ACCEPTABLE, ContentFormat::PlainText);
                    }
                }
            }
            _ => return Answer::empty(codes::NOT_ACCEPTABLE, ContentFormat::PlainText),
        };
        let fallback = if multiple {
            ContentFormat::SenmlCbor
        } else if definition.is_some_and(|def| def.ty == crate::model::DataType::Opaque) {
            ContentFormat::Opaque
        } else {
            ContentFormat::PlainText
        };
        let format = match negotiate(preferred, multiple, fallback) {
            Ok(format) if format.is_implemented() => format,
            _ => return Answer::empty(codes::NOT_ACCEPTABLE, ContentFormat::PlainText),
        };

        // One dispatch for the formats that carry a record set. `negotiate` above already
        // rejected anything `is_implemented` does not cover, so a format arriving here
        // that this match does not name is genuinely singular and falls through to the
        // plain-text/opaque path below — there is no unreachable per-format `cfg` arm.
        let structured = match format {
            #[cfg(feature = "cbor")]
            ContentFormat::SenmlCbor => {
                Some(self.read_senml(server, object, path, Self::scratch(out)))
            }
            #[cfg(feature = "json")]
            ContentFormat::SenmlJson => {
                Some(self.read_senml_json(server, object, path, Self::scratch(out)))
            }
            ContentFormat::Tlv => {
                Some(self.encode_tlv(Some(server), object, path, Self::scratch(out)))
            }
            #[cfg(feature = "cbor")]
            ContentFormat::Lwm2mCbor => {
                Some(self.read_lwm2m_cbor(server, object, path, Self::scratch(out)))
            }
            _ => None,
        };
        if let Some(result) = structured {
            return match result {
                Ok(len) => Answer::content(len, format),
                Err(error) => Answer::empty(error_for(Operation::Read, error), format),
            };
        }

        let value = match object.read(path) {
            Ok(value) => value,
            Err(e) => return Answer::empty(error_for(Operation::Read, e), format),
        };
        let scratch = Self::scratch(out);
        #[cfg(feature = "cbor")]
        if format == ContentFormat::Cbor {
            return match crate::cbor_value::encode(value, scratch) {
                Ok(len) => Answer::content(len, format),
                Err(error) => Answer::empty(error_for(Operation::Read, error), format),
            };
        }
        if let ResourceValue::Opaque(bytes) = value {
            if format != ContentFormat::Opaque {
                return Answer::empty(codes::NOT_ACCEPTABLE, format);
            }
            if bytes.len() > scratch.len() {
                return Answer::empty(codes::INTERNAL_ERROR, ContentFormat::Opaque);
            }
            scratch[..bytes.len()].copy_from_slice(bytes);
            return Answer::content(bytes.len(), ContentFormat::Opaque);
        }
        if format != ContentFormat::PlainText {
            return Answer::empty(codes::NOT_ACCEPTABLE, format);
        }
        let mut writer = Writer::new(scratch);
        match write_plain_text(&value, &mut writer) {
            Ok(()) => Answer::content(writer.len(), format),
            Err(e) => Answer::empty(error_for(Operation::Read, e), format),
        }
    }

    pub(super) fn read_composite(
        &self,
        server: ServerId,
        message: &Message<'_>,
        out: &mut [u8],
    ) -> Answer {
        if message.option_uint(option::CONTENT_FORMAT)
            != Some(ContentFormat::SenmlEtchCbor.id() as u32)
        {
            return Answer::empty(codes::UNSUPPORTED_FORMAT, ContentFormat::PlainText);
        }
        let response_format = match message.option_uint(option::ACCEPT) {
            None | Some(112) => ContentFormat::SenmlCbor,
            _ => return Answer::empty(codes::NOT_ACCEPTABLE, ContentFormat::PlainText),
        };
        #[cfg(feature = "cbor")]
        {
            match self.read_composite_senml(server, message.payload, Self::scratch(out)) {
                Ok(len) => Answer::content(len, response_format),
                Err(error) => Answer::empty(error_for(Operation::Read, error), response_format),
            }
        }
        #[cfg(not(feature = "cbor"))]
        {
            let _ = (server, out, response_format);
            Answer::empty(codes::UNSUPPORTED_FORMAT, ContentFormat::PlainText)
        }
    }

    #[cfg(feature = "cbor")]
    pub(super) fn composite_paths(
        &self,
        server: ServerId,
        payload: &[u8],
    ) -> Result<([Path; MAX_COMPOSITE_PATHS], usize), Error> {
        let mut paths = [Path::ROOT; MAX_COMPOSITE_PATHS];
        let mut len = 0usize;
        let mut decoder = SenmlFetchDecoder::new_prefixed(payload, self.alternate_prefix())?;
        while let Some(record) = decoder.next_record()? {
            if record.path.depth() < 3 {
                return Err(Error::Malformed);
            }
            let object = self
                .client
                .object(record.path.object().ok_or(Error::Malformed)?)
                .ok_or(Error::NotFound)?;
            check_access(object, record.path, Operation::Read)?;
            if self
                .authorize(server, record.path, Operation::Read)
                .is_err()
            {
                continue;
            }
            if paths[..len].contains(&record.path) {
                return Err(Error::Malformed);
            }
            let slot = paths.get_mut(len).ok_or(Error::CapacityExceeded)?;
            *slot = record.path;
            len += 1;
        }
        decoder.finish()?;
        if len == 0 {
            return Err(Error::Unauthorized);
        }
        Ok((paths, len))
    }

    pub(super) fn register_observation_composite(
        &mut self,
        server: ServerId,
        message: &Message<'_>,
        format: ContentFormat,
        now: Millis,
    ) -> Result<(), Error> {
        if message.option_uint(option::CONTENT_FORMAT)
            != Some(ContentFormat::SenmlEtchCbor.id() as u32)
        {
            return Err(Error::UnsupportedFormat);
        }
        #[cfg(feature = "cbor")]
        {
            let (paths, len) = self.composite_paths(server, message.payload)?;
            self.client
                .observe_composite(server, &paths[..len], message.token, format)?;
            for path in &paths[..len] {
                let value = self.numeric_value(*path);
                let pmax = self.attributes.effective(server, *path).effective_pmax();
                if let Some(observation) =
                    self.client
                        .observation_path_mut(server, message.token, *path)
                {
                    observation.last_sent_at = Some(now);
                    observation.last_sample = value;
                    observation.last_sent_value = value;
                    observation.due_at = pmax.map(|seconds| now + seconds as Millis * 1_000);
                }
            }
            Ok(())
        }
        #[cfg(not(feature = "cbor"))]
        {
            let _ = (server, message, format, now);
            Err(Error::UnsupportedFormat)
        }
    }

    pub(super) fn cancel_observation_composite(
        &mut self,
        server: ServerId,
        message: &Message<'_>,
    ) -> Result<(), Error> {
        if message.option_uint(option::CONTENT_FORMAT)
            != Some(ContentFormat::SenmlEtchCbor.id() as u32)
        {
            return Err(Error::UnsupportedFormat);
        }
        #[cfg(feature = "cbor")]
        {
            let (paths, len) = self.composite_paths(server, message.payload)?;
            if self
                .client
                .cancel_observe_composite(server, message.token, &paths[..len])
            {
                Ok(())
            } else {
                Err(Error::NotFound)
            }
        }
        #[cfg(not(feature = "cbor"))]
        {
            let _ = (server, message);
            Err(Error::UnsupportedFormat)
        }
    }

    pub(super) fn write_composite(
        &mut self,
        server: ServerId,
        message: &Message<'_>,
    ) -> Result<(), Error> {
        let format = message
            .option_uint(option::CONTENT_FORMAT)
            .and_then(|id| u16::try_from(id).ok())
            .and_then(ContentFormat::from_id)
            .ok_or(Error::UnsupportedFormat)?;
        if !matches!(
            format,
            ContentFormat::SenmlCbor | ContentFormat::SenmlEtchCbor
        ) {
            return Err(Error::UnsupportedFormat);
        }
        #[cfg(feature = "cbor")]
        {
            // First pass is the transaction's prepare phase. No object is mutated until
            // every path, permission, type, and application-specific constraint passes.
            let mut decoder = SenmlDecoder::new_prefixed(message.payload, self.alternate_prefix())?;
            while let Some(record) = decoder.next_record()? {
                let object_id = record.path.object().ok_or(Error::Malformed)?;
                let object = self.client.object(object_id).ok_or(Error::NotFound)?;
                let definition =
                    check_access(object, record.path, Operation::Write)?.ok_or(Error::Malformed)?;
                self.authorize(server, record.path, Operation::Write)?;
                let value = record.value_as(definition.ty)?;
                object.validate_write(record.path, value)?;
            }
            decoder.finish()?;

            // By the Object contract, a prepared write cannot fail while no intervening
            // mutation occurred. Applying only after the complete prepare pass gives the
            // operation all-or-nothing semantics without an allocation-backed journal.
            let mut decoder = SenmlDecoder::new_prefixed(message.payload, self.alternate_prefix())?;
            while let Some(record) = decoder.next_record()? {
                let object_id = record.path.object().ok_or(Error::Malformed)?;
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
                self.client
                    .object_mut(object_id)
                    .ok_or(Error::NotFound)?
                    .write(record.path, value)?;
            }
            decoder.finish()
        }
        #[cfg(not(feature = "cbor"))]
        {
            let _ = (server, message);
            Err(Error::UnsupportedFormat)
        }
    }

    #[cfg(feature = "cbor")]
    pub(super) fn read_composite_senml(
        &self,
        server: ServerId,
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        // Validate the complete selector pack before touching the model.
        let prefix = self.alternate_prefix();
        let mut selectors = SenmlFetchDecoder::new_prefixed(payload, prefix)?;
        while selectors.next_record()?.is_some() {}
        selectors.finish()?;

        let mut any_authorized_instance = false;
        for object in self.client.objects() {
            for instance in instance_ids(object) {
                let instance_path = Path::from_ids(&[object.id(), instance])?;
                if fetch_targets(payload, prefix, instance_path)?
                    && self.access.allows(
                        server,
                        Target::instance(object.id(), instance),
                        Operation::Read,
                    )
                    && !matches!(object.id(), 0 | 21 | 23)
                {
                    any_authorized_instance = true;
                }
            }
        }
        if !any_authorized_instance {
            return Err(Error::Unauthorized);
        }

        let mut count = 0u32;
        for object in self.client.objects() {
            visit_readable(object, Path::ROOT, true, |path, _| {
                if fetch_selects(payload, prefix, path)?
                    && self.authorize(server, path, Operation::Read).is_ok()
                {
                    count = count.checked_add(1).ok_or(Error::CapacityExceeded)?;
                }
                Ok(())
            })?;
        }

        // Absolute Names avoid inventing a common base for paths spanning objects.
        let mut encoder = SenmlEncoder::new_prefixed(Path::ROOT, prefix, None, count, out)?;
        for object in self.client.objects() {
            visit_readable(object, Path::ROOT, true, |path, value| {
                if fetch_selects(payload, prefix, path)?
                    && self.authorize(server, path, Operation::Read).is_ok()
                {
                    encoder.push(SenmlRecord {
                        path,
                        time: None,
                        value,
                    })?;
                }
                Ok(())
            })?;
        }
        encoder.finish()
    }

    #[cfg(feature = "cbor")]
    pub(super) fn read_lwm2m_cbor(
        &self,
        server: ServerId,
        object: &dyn Object,
        target: Path,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let any_authorized_instance = instance_ids(object).any(|instance| {
            self.access.allows(
                server,
                Target::instance(object.id(), instance),
                Operation::Read,
            )
        });
        if !any_authorized_instance || matches!(object.id(), 0 | 21 | 23) {
            return Err(Error::Unauthorized);
        }
        let mut count = 0u32;
        visit_readable(object, target, false, |path, _| {
            if self.authorize(server, path, Operation::Read).is_ok() {
                count = count.checked_add(1).ok_or(Error::CapacityExceeded)?;
            }
            Ok(())
        })?;
        let mut encoder = crate::lwm2m_cbor::MapEncoder::new(count, out)?;
        visit_readable(object, target, false, |path, value| {
            if self.authorize(server, path, Operation::Read).is_ok() {
                encoder.push(crate::lwm2m_cbor::Record { path, value })?;
            }
            Ok(())
        })?;
        encoder.finish()
    }

    #[cfg(feature = "cbor")]
    pub(super) fn read_senml(
        &self,
        server: ServerId,
        object: &dyn Object,
        target: Path,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let any_authorized_instance = instance_ids(object).any(|instance| {
            self.access.allows(
                server,
                Target::instance(object.id(), instance),
                Operation::Read,
            )
        });
        if !any_authorized_instance || matches!(object.id(), 0 | 21 | 23) {
            return Err(Error::Unauthorized);
        }
        let mut count = 0u32;
        visit_readable(object, target, false, |path, _| {
            // Object-level Read aggregates only instances this server may read.
            // Instance/resource reads were already authorized before reaching here.
            if self.authorize(server, path, Operation::Read).is_ok() {
                count = count.checked_add(1).ok_or(Error::CapacityExceeded)?;
            }
            Ok(())
        })?;
        let mut encoder =
            SenmlEncoder::new_prefixed(target, self.alternate_prefix(), None, count, out)?;
        visit_readable(object, target, false, |path, value| {
            if self.authorize(server, path, Operation::Read).is_ok() {
                encoder.push(SenmlRecord {
                    path,
                    time: None,
                    value,
                })?;
            }
            Ok(())
        })?;
        encoder.finish()
    }

    #[cfg(feature = "json")]
    pub(super) fn read_senml_json(
        &self,
        server: ServerId,
        object: &dyn Object,
        target: Path,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let any_authorized_instance = instance_ids(object).any(|instance| {
            self.access.allows(
                server,
                Target::instance(object.id(), instance),
                Operation::Read,
            )
        });
        if !any_authorized_instance || matches!(object.id(), 0 | 21 | 23) {
            return Err(Error::Unauthorized);
        }
        let mut count = 0usize;
        visit_readable(object, target, false, |path, _| {
            if self.authorize(server, path, Operation::Read).is_ok() {
                count = count.checked_add(1).ok_or(Error::CapacityExceeded)?;
            }
            Ok(())
        })?;
        let mut encoder =
            JsonEncoder::new_prefixed(target, self.alternate_prefix(), None, count, out)?;
        visit_readable(object, target, false, |path, value| {
            if self.authorize(server, path, Operation::Read).is_ok() {
                encoder.push(JsonRecord {
                    path,
                    time: None,
                    value,
                })?;
            }
            Ok(())
        })?;
        encoder.finish()
    }

    pub(super) fn encode_tlv(
        &self,
        server: Option<ServerId>,
        object: &dyn Object,
        target: Path,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let any_authorized_instance = instance_ids(object).any(|instance| {
            server.is_none_or(|server| {
                self.access.allows(
                    server,
                    Target::instance(object.id(), instance),
                    Operation::Read,
                )
            })
        });
        if !any_authorized_instance || (server.is_some() && matches!(object.id(), 0 | 21 | 23)) {
            return Err(Error::Unauthorized);
        }

        let mut encoder = TlvEncoder::new(out);
        for instance in instance_ids(object) {
            if target.instance().is_some_and(|wanted| wanted != instance)
                || server.is_some_and(|server| {
                    !self.access.allows(
                        server,
                        Target::instance(object.id(), instance),
                        Operation::Read,
                    )
                })
            {
                continue;
            }
            let wrap_instance = target.depth() == 1;
            if wrap_instance {
                encoder.begin_object_instance(instance)?;
            }
            for definition in object.resources() {
                if !definition.access.read
                    || target
                        .resource()
                        .is_some_and(|wanted| wanted != definition.id)
                {
                    continue;
                }
                let resource = Path::from_ids(&[object.id(), instance, definition.id])?;
                if server.is_some_and(|server| {
                    self.authorize(server, resource, Operation::Read).is_err()
                }) {
                    continue;
                }
                if definition.multiple {
                    encoder.begin_multiple_resource(definition.id)?;
                    for resource_instance in resource_instance_ids(object, resource) {
                        if target
                            .resource_instance()
                            .is_some_and(|wanted| wanted != resource_instance)
                        {
                            continue;
                        }
                        let path = resource.child(resource_instance)?;
                        match object.read(path) {
                            Ok(value) => {
                                encoder.resource_instance(resource_instance, value)?;
                            }
                            Err(Error::NotFound) => {}
                            Err(error) => return Err(error),
                        }
                    }
                    encoder.end()?;
                } else {
                    match object.read(resource) {
                        Ok(value) => encoder.resource(definition.id, value)?,
                        Err(Error::NotFound) => {}
                        Err(error) => return Err(error),
                    }
                }
            }
            if wrap_instance {
                encoder.end()?;
            }
        }
        encoder.finish()
    }

    #[cfg(feature = "cbor")]
    pub(super) fn render_composite_observation(
        &self,
        server: ServerId,
        token: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let mut count = 0u32;
        for object in self.client.objects() {
            visit_readable(object, Path::ROOT, true, |path, _| {
                if self.client.composite_selects(server, token, path)
                    && self.authorize(server, path, Operation::Read).is_ok()
                {
                    count = count.checked_add(1).ok_or(Error::CapacityExceeded)?;
                }
                Ok(())
            })?;
        }
        if count == 0 {
            return Err(Error::Unauthorized);
        }
        let mut encoder =
            SenmlEncoder::new_prefixed(Path::ROOT, self.alternate_prefix(), None, count, out)?;
        for object in self.client.objects() {
            visit_readable(object, Path::ROOT, true, |path, value| {
                if self.client.composite_selects(server, token, path)
                    && self.authorize(server, path, Operation::Read).is_ok()
                {
                    encoder.push(SenmlRecord {
                        path,
                        time: None,
                        value,
                    })?;
                }
                Ok(())
            })?;
        }
        encoder.finish()
    }

    pub(super) fn numeric_value(&self, path: Path) -> Option<f64> {
        let object = self.client.object(path.object()?)?;
        match object.read(path).ok()? {
            ResourceValue::Int(value) | ResourceValue::Time(value) => Some(value as f64),
            ResourceValue::Uint(value) => Some(value as f64),
            ResourceValue::Float(value) => Some(value),
            ResourceValue::Bool(value) => Some(if value { 1.0 } else { 0.0 }),
            _ => None,
        }
    }

    pub(super) fn boolean_value(&self, path: Path) -> Option<bool> {
        let object = self.client.object(path.object()?)?;
        match object.read(path).ok()? {
            ResourceValue::Bool(value) => Some(value),
            _ => None,
        }
    }
}
