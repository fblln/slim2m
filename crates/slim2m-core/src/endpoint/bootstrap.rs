//! The Bootstrap interface: Write, Delete, Read, Discover, Pack and Finish.

use super::*;

impl<'a, 'o: 'a, const S: usize, const O: usize, A: AccessControl, const T: usize>
    Endpoint<'a, 'o, S, O, A, T>
{
    pub(super) fn bootstrap_write(
        &mut self,
        path: Path,
        message: &Message<'_>,
        scratch: &mut [u8],
    ) -> Result<(), Error> {
        #[cfg(not(feature = "json"))]
        let _ = scratch;
        let object_id = path.object().ok_or(Error::NotFound)?;
        let object = self.client.object(object_id).ok_or(Error::NotFound)?;
        let format = match message.option_uint(option::CONTENT_FORMAT) {
            None | Some(0) => ContentFormat::PlainText,
            Some(id) => u16::try_from(id)
                .ok()
                .and_then(ContentFormat::from_id)
                .ok_or(Error::UnsupportedFormat)?,
        };

        if path.depth() == 3
            && !matches!(
                format,
                ContentFormat::SenmlCbor
                    | ContentFormat::SenmlJson
                    | ContentFormat::Lwm2mCbor
                    | ContentFormat::Tlv
            )
        {
            let definition = object
                .resources()
                .iter()
                .find(|definition| definition.id == path.resource().unwrap_or(u16::MAX))
                .copied()
                .ok_or(Error::NotFound)?;
            self.ensure_bootstrap_instance(object_id, path.instance().ok_or(Error::Malformed)?)?;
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
            return self
                .client
                .object_mut(object_id)
                .ok_or(Error::NotFound)?
                .write(path, value);
        }

        if format == ContentFormat::Tlv {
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
                record.value_as(definition.ty)?;
            }
            decoder.finish()?;
            if path.depth() == 2 {
                self.ensure_bootstrap_instance(
                    object_id,
                    path.instance().ok_or(Error::Malformed)?,
                )?;
                self.client
                    .object_mut(object_id)
                    .ok_or(Error::NotFound)?
                    .reset(path.instance().ok_or(Error::Malformed)?)?;
            }
            let mut decoder = TlvDecoder::new(path, message.payload)?;
            while let Some(record) = decoder.next_record()? {
                let record_object = record.path.object().ok_or(Error::Malformed)?;
                let instance = record.path.instance().ok_or(Error::Malformed)?;
                self.ensure_bootstrap_instance(record_object, instance)?;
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
                record.value_as(definition.ty)?;
            }
            decoder.finish()?;
            if path.depth() == 2 {
                self.ensure_bootstrap_instance(
                    object_id,
                    path.instance().ok_or(Error::Malformed)?,
                )?;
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
                let instance = record.path.instance().ok_or(Error::Malformed)?;
                self.ensure_bootstrap_instance(record_object, instance)?;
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
            }
            return decoder.finish();
        }

        #[cfg(feature = "cbor")]
        {
            if !matches!(format, ContentFormat::SenmlCbor | ContentFormat::Lwm2mCbor) {
                return Err(Error::UnsupportedFormat);
            }
            self.validate_bootstrap_records(path, format, message.payload)?;
            if path.depth() == 2 {
                self.ensure_bootstrap_instance(
                    object_id,
                    path.instance().ok_or(Error::Malformed)?,
                )?;
                self.client
                    .object_mut(object_id)
                    .ok_or(Error::NotFound)?
                    .reset(path.instance().ok_or(Error::Malformed)?)?;
            }
            if format == ContentFormat::Lwm2mCbor {
                let mut decoder = crate::lwm2m_cbor::MapDecoder::new(message.payload)?;
                while let Some(record) = decoder.next_record()? {
                    let record_object = record.path.object().ok_or(Error::Malformed)?;
                    let instance = record.path.instance().ok_or(Error::Malformed)?;
                    self.ensure_bootstrap_instance(record_object, instance)?;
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
                }
                return decoder.finish();
            }
            let mut decoder = SenmlDecoder::new_prefixed(message.payload, self.alternate_prefix())?;
            while let Some(record) = decoder.next_record()? {
                let record_object = record.path.object().ok_or(Error::Malformed)?;
                let instance = record.path.instance().ok_or(Error::Malformed)?;
                self.ensure_bootstrap_instance(record_object, instance)?;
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
            }
            decoder.finish()
        }
        #[cfg(not(feature = "cbor"))]
        {
            Err(Error::UnsupportedFormat)
        }
    }

    #[cfg(feature = "cbor")]
    pub(super) fn apply_bootstrap_pack<'p>(
        &mut self,
        payload: &'p [u8],
        records: &mut [Option<BootstrapPackRecord<'p>>],
        rollback: &mut [u8],
    ) -> Result<(), Error>
    where
        'a: 'p,
        'o: 'p,
    {
        records.fill(None);
        let mut len = 0usize;
        let mut decoder = SenmlDecoder::new_prefixed(payload, self.alternate_prefix())?;
        while let Some(record) = decoder.next_record()? {
            if record.path.depth() < 3 || record.path.object() == Some(3) {
                return Err(Error::Malformed);
            }
            let object_id = record.path.object().ok_or(Error::Malformed)?;
            let object = self.client.object(object_id).ok_or(Error::NotFound)?;
            let Some(definition) = object
                .resources()
                .iter()
                .find(|definition| definition.id == record.path.resource().unwrap_or(u16::MAX))
                .copied()
            else {
                // Core §6.1.7.7: unsupported optional resources do not invalidate a pack.
                continue;
            };
            let value = record.value_as(definition.ty)?;
            object.validate_write(record.path, value)?;
            if records[..len]
                .iter()
                .flatten()
                .any(|prepared| prepared.path == record.path)
            {
                return Err(Error::Malformed);
            }
            let slot = records.get_mut(len).ok_or(Error::CapacityExceeded)?;
            *slot = Some(BootstrapPackRecord {
                path: record.path,
                value,
            });
            len += 1;
        }
        decoder.finish()?;
        if len == 0 {
            return Err(Error::Malformed);
        }

        // Snapshot each replaced Object exactly once before the first mutation.
        let mut rollback_len = 0usize;
        for index in 0..len {
            let object_id = records[index].unwrap().path.object().unwrap();
            if records[..index]
                .iter()
                .flatten()
                .any(|record| record.path.object() == Some(object_id))
            {
                continue;
            }
            let header_end = rollback_len.checked_add(4).ok_or(Error::BufferTooSmall)?;
            if header_end > rollback.len() {
                return Err(Error::BufferTooSmall);
            }
            let snapshot_len = self
                .client
                .object(object_id)
                .ok_or(Error::NotFound)?
                .bootstrap_snapshot(&mut rollback[header_end..])?;
            let snapshot_len_u16 =
                u16::try_from(snapshot_len).map_err(|_| Error::CapacityExceeded)?;
            rollback[rollback_len..rollback_len + 2].copy_from_slice(&object_id.to_be_bytes());
            rollback[rollback_len + 2..header_end].copy_from_slice(&snapshot_len_u16.to_be_bytes());
            rollback_len = header_end
                .checked_add(snapshot_len)
                .ok_or(Error::BufferTooSmall)?;
        }

        let applied = (|| {
            for index in 0..len {
                let object_id = records[index].unwrap().path.object().unwrap();
                if records[..index]
                    .iter()
                    .flatten()
                    .any(|record| record.path.object() == Some(object_id))
                {
                    continue;
                }
                self.bootstrap_delete(Path::from_ids(&[object_id])?)?;
            }
            for prepared in records[..len].iter().flatten().copied() {
                let object_id = prepared.path.object().ok_or(Error::Malformed)?;
                let instance = prepared.path.instance().ok_or(Error::Malformed)?;
                self.ensure_bootstrap_instance(object_id, instance)?;
                self.client
                    .object_mut(object_id)
                    .ok_or(Error::NotFound)?
                    .write(prepared.path, prepared.value)?;
            }
            self.validate_bootstrap_configuration()
        })();
        if let Err(error) = applied {
            self.restore_bootstrap_pack(&rollback[..rollback_len])?;
            return Err(error);
        }
        Ok(())
    }

    #[cfg(feature = "cbor")]
    pub(super) fn restore_bootstrap_pack(&mut self, rollback: &[u8]) -> Result<(), Error> {
        let mut offset = 0usize;
        while offset < rollback.len() {
            let header = rollback.get(offset..offset + 4).ok_or(Error::Malformed)?;
            let object_id = u16::from_be_bytes([header[0], header[1]]);
            let len = u16::from_be_bytes([header[2], header[3]]) as usize;
            offset += 4;
            let end = offset.checked_add(len).ok_or(Error::Malformed)?;
            let snapshot = rollback.get(offset..end).ok_or(Error::Malformed)?;
            self.client
                .object_mut(object_id)
                .ok_or(Error::NotFound)?
                .restore_bootstrap_snapshot(snapshot)?;
            offset = end;
        }
        Ok(())
    }

    pub(super) fn ensure_bootstrap_instance(
        &mut self,
        object: u16,
        instance: u16,
    ) -> Result<(), Error> {
        let exists = self
            .client
            .object(object)
            .is_some_and(|object| instance_ids(object).any(|current| current == instance));
        if !exists {
            self.client
                .object_mut(object)
                .ok_or(Error::NotFound)?
                .create(Some(instance))?;
        }
        Ok(())
    }

    pub(super) fn validate_bootstrap_configuration(&self) -> Result<(), Error> {
        for object in self.client.objects() {
            object.validate_bootstrap()?;
        }

        let security = self.client.object(0).ok_or(Error::NotFound)?;
        let servers = self.client.object(1).ok_or(Error::NotFound)?;
        let mut bootstrap_accounts = 0usize;
        let mut regular_accounts = 0usize;

        for security_index in 0..security.instance_count() {
            let instance = security
                .instance_at(security_index)
                .ok_or(Error::Malformed)?;
            let bootstrap = security.read(Path::from_ids(&[0, instance, 1])?)?;
            match bootstrap {
                ResourceValue::Bool(true) => {
                    bootstrap_accounts += 1;
                    if bootstrap_accounts > 1 {
                        return Err(Error::Malformed);
                    }
                }
                ResourceValue::Bool(false) => {
                    let short_id = match security.read(Path::from_ids(&[0, instance, 10])?)? {
                        ResourceValue::Int(value) if value > 0 && value < u16::MAX as i64 => {
                            value as u16
                        }
                        _ => return Err(Error::Malformed),
                    };
                    let mut matches = 0usize;
                    for server_index in 0..servers.instance_count() {
                        let server_instance =
                            servers.instance_at(server_index).ok_or(Error::Malformed)?;
                        if servers.read(Path::from_ids(&[1, server_instance, 0])?)
                            == Ok(ResourceValue::Int(short_id as i64))
                        {
                            matches += 1;
                        }
                    }
                    if matches != 1 {
                        return Err(Error::Malformed);
                    }
                    regular_accounts += 1;
                }
                _ => return Err(Error::Malformed),
            }
        }

        if regular_accounts == 0 {
            return Err(Error::Malformed);
        }
        for server_index in 0..servers.instance_count() {
            let instance = servers.instance_at(server_index).ok_or(Error::Malformed)?;
            let short_id = match servers.read(Path::from_ids(&[1, instance, 0])?)? {
                ResourceValue::Int(value) if value > 0 && value < u16::MAX as i64 => value as u16,
                _ => return Err(Error::Malformed),
            };
            let mut matches = 0usize;
            for security_index in 0..security.instance_count() {
                let security_instance = security
                    .instance_at(security_index)
                    .ok_or(Error::Malformed)?;
                let is_regular = security.read(Path::from_ids(&[0, security_instance, 1])?)
                    == Ok(ResourceValue::Bool(false));
                if is_regular
                    && security.read(Path::from_ids(&[0, security_instance, 10])?)
                        == Ok(ResourceValue::Int(short_id as i64))
                {
                    matches += 1;
                }
            }
            if matches != 1 {
                return Err(Error::Malformed);
            }
        }
        Ok(())
    }

    pub(super) fn complete_bootstrap(
        &mut self,
        now: Millis,
        server: ServerId,
    ) -> Result<(), Error> {
        self.validate_bootstrap_configuration()?;
        self.clear_in_flight(server);
        let step = self.client.handle(now, server, Input::BootstrapFinished);
        if step.action != Action::SendRegister {
            return Err(Error::Malformed);
        }
        let registration = self.find_mut(server).ok_or(Error::NotFound)?;
        registration.wake_at = step.wake_at;
        registration.pending_action = Some(step.action);
        Ok(())
    }

    pub(super) fn bootstrap_delete(&mut self, path: Path) -> Result<(), Error> {
        if path.depth() == 2 {
            let object_id = path.object().ok_or(Error::Malformed)?;
            if object_id == 3 {
                return Ok(());
            }
            let instance = path.instance().ok_or(Error::Malformed)?;
            let object = self.client.object_mut(object_id).ok_or(Error::NotFound)?;
            if object_id == 0
                && object
                    .read(Path::from_ids(&[0, instance, 1])?)
                    .is_ok_and(|value| value == ResourceValue::Bool(true))
            {
                return Ok(());
            }
            object.delete(instance)?;
            self.forget_bootstrap_subtree(Path::from_ids(&[object_id, instance])?);
            return Ok(());
        }

        let target_object = path.object();
        let mut registry_index = 0;
        while registry_index < self.client.object_count() {
            let object_id = self
                .client
                .object_at_mut(registry_index)
                .ok_or(Error::NotFound)?
                .id();
            if object_id == 3 || target_object.is_some_and(|target| target != object_id) {
                registry_index += 1;
                continue;
            }
            loop {
                let instance = {
                    let object = self
                        .client
                        .object_at_mut(registry_index)
                        .ok_or(Error::NotFound)?;
                    (0..object.instance_count()).find_map(|index| {
                        let instance = object.instance_at(index)?;
                        if object_id == 0
                            && object
                                .read(Path::from_ids(&[0, instance, 1]).ok()?)
                                .is_ok_and(|value| value == ResourceValue::Bool(true))
                        {
                            None
                        } else {
                            Some(instance)
                        }
                    })
                };
                let Some(instance) = instance else {
                    break;
                };
                self.client
                    .object_at_mut(registry_index)
                    .ok_or(Error::NotFound)?
                    .delete(instance)?;
                self.forget_bootstrap_subtree(Path::from_ids(&[object_id, instance])?);
            }
            registry_index += 1;
        }
        if target_object.is_some() && self.client.object(target_object.unwrap_or(0)).is_none() {
            return Err(Error::NotFound);
        }
        Ok(())
    }

    pub(super) fn forget_bootstrap_subtree(&mut self, path: Path) {
        self.attributes.forget_subtree(path);
        self.client.forget_observations_below(path);
        if let (Some(object), Some(instance)) = (path.object(), path.instance()) {
            self.access.forget(Target::instance(object, instance));
        }
    }

    #[cfg(feature = "cbor")]
    pub(super) fn validate_bootstrap_records(
        &self,
        target: Path,
        format: ContentFormat,
        payload: &[u8],
    ) -> Result<(), Error> {
        let validate = |path: Path, ty: crate::model::DataType| -> Result<(), Error> {
            if !target.contains(&path) {
                return Err(Error::Malformed);
            }
            let object = self
                .client
                .object(path.object().ok_or(Error::Malformed)?)
                .ok_or(Error::NotFound)?;
            let definition = object
                .resources()
                .iter()
                .find(|definition| definition.id == path.resource().unwrap_or(u16::MAX))
                .ok_or(Error::NotFound)?;
            if definition.ty != ty {
                return Err(Error::TypeMismatch);
            }
            Ok(())
        };
        if format == ContentFormat::Lwm2mCbor {
            let mut decoder = crate::lwm2m_cbor::MapDecoder::new(payload)?;
            while let Some(record) = decoder.next_record()? {
                let object = self
                    .client
                    .object(record.path.object().ok_or(Error::Malformed)?)
                    .ok_or(Error::NotFound)?;
                let definition = object
                    .resources()
                    .iter()
                    .find(|definition| definition.id == record.path.resource().unwrap_or(u16::MAX))
                    .ok_or(Error::NotFound)?;
                record.value_as(definition.ty)?;
                validate(record.path, definition.ty)?;
            }
            return decoder.finish();
        }
        let mut decoder = SenmlDecoder::new_prefixed(payload, self.alternate_prefix())?;
        while let Some(record) = decoder.next_record()? {
            let object = self
                .client
                .object(record.path.object().ok_or(Error::Malformed)?)
                .ok_or(Error::NotFound)?;
            let definition = object
                .resources()
                .iter()
                .find(|definition| definition.id == record.path.resource().unwrap_or(u16::MAX))
                .ok_or(Error::NotFound)?;
            record.value_as(definition.ty)?;
            validate(record.path, definition.ty)?;
        }
        decoder.finish()
    }

    pub(super) fn bootstrap_read(
        &self,
        path: Path,
        message: &Message<'_>,
        out: &mut [u8],
    ) -> Answer {
        let object = match path.object().and_then(|id| self.client.object(id)) {
            Some(object) => object,
            None => return Answer::empty(codes::NOT_FOUND, ContentFormat::PlainText),
        };
        if path
            .instance()
            .is_some_and(|wanted| !instance_ids(object).any(|instance| instance == wanted))
        {
            return Answer::empty(codes::NOT_FOUND, ContentFormat::PlainText);
        }
        let format = match (
            message.option(option::ACCEPT),
            message
                .option_uint(option::ACCEPT)
                .and_then(|id| u16::try_from(id).ok())
                .and_then(ContentFormat::from_id),
        ) {
            (None, _) | (_, Some(ContentFormat::SenmlCbor)) => ContentFormat::SenmlCbor,
            (_, Some(ContentFormat::Lwm2mCbor)) => ContentFormat::Lwm2mCbor,
            (_, Some(ContentFormat::SenmlJson)) => ContentFormat::SenmlJson,
            (_, Some(ContentFormat::Tlv)) => ContentFormat::Tlv,
            _ => return Answer::empty(codes::NOT_ACCEPTABLE, ContentFormat::PlainText),
        };
        // Unlike `read`, this path picks the format straight from Accept with no
        // `negotiate` guard, so a format whose codec is not compiled in really can arrive
        // here. `None` means exactly that, and answers 4.06.
        let encoded = match format {
            ContentFormat::Tlv => Some(self.encode_tlv(None, object, path, Self::scratch(out))),
            #[cfg(feature = "json")]
            ContentFormat::SenmlJson => {
                Some(self.bootstrap_read_senml_json(object, path, Self::scratch(out)))
            }
            #[cfg(feature = "cbor")]
            ContentFormat::Lwm2mCbor => {
                Some(self.bootstrap_read_lwm2m_cbor(object, path, Self::scratch(out)))
            }
            #[cfg(feature = "cbor")]
            ContentFormat::SenmlCbor => {
                Some(self.bootstrap_read_senml(object, path, Self::scratch(out)))
            }
            _ => None,
        };
        match encoded {
            Some(Ok(len)) => Answer::content(len, format),
            Some(Err(error)) => Answer::empty(error_for(Operation::Read, error), format),
            None => Answer::empty(codes::NOT_ACCEPTABLE, ContentFormat::PlainText),
        }
    }

    pub(super) fn bootstrap_discover(&self, target: Path, out: &mut [u8]) -> Result<usize, Error> {
        let selected = target.object();
        if selected.is_some_and(|id| self.client.object(id).is_none()) {
            return Err(Error::NotFound);
        }
        let version = match self.default_version {
            Version::V1_1 => (1, 1),
            Version::V1_2 => (1, 2),
        };
        let mut links = LinkList::new(out);
        links.push_bootstrap_root(version)?;
        for object in self
            .client
            .objects()
            .filter(|object| selected.is_none_or(|id| object.id() == id))
        {
            let object_version = object.version();
            if object.instance_count() == 0 || object_version != crate::model::ObjectVersion::V1_0 {
                links.push_object(
                    Path::from_ids(&[object.id()])?,
                    (object_version != crate::model::ObjectVersion::V1_0)
                        .then_some((object_version.major, object_version.minor)),
                )?;
            }
            for instance in instance_ids(object) {
                let path = Path::from_ids(&[object.id(), instance])?;
                if object.id() == 0 {
                    let bootstrap = object.read(Path::from_ids(&[0, instance, 1])?)?;
                    if bootstrap == ResourceValue::Bool(true) {
                        links.push_bootstrap_account(path, None, None)?;
                    } else {
                        let short_server_id =
                            match object.read(Path::from_ids(&[0, instance, 10])?)? {
                                ResourceValue::Int(value) => u16::try_from(value).ok(),
                                ResourceValue::Uint(value) => u16::try_from(value).ok(),
                                _ => None,
                            }
                            .ok_or(Error::Malformed)?;
                        let uri = match object.read(Path::from_ids(&[0, instance, 0])?)? {
                            ResourceValue::Str(uri) => uri,
                            _ => return Err(Error::Malformed),
                        };
                        links.push_bootstrap_account(path, Some(short_server_id), Some(uri))?;
                    }
                } else if object.id() == 1 {
                    let short_server_id = match object.read(Path::from_ids(&[1, instance, 0])?)? {
                        ResourceValue::Int(value) => u16::try_from(value).ok(),
                        ResourceValue::Uint(value) => u16::try_from(value).ok(),
                        _ => None,
                    }
                    .ok_or(Error::Malformed)?;
                    links.push_bootstrap_account(path, Some(short_server_id), None)?;
                } else {
                    links.push(path)?;
                }
            }
        }
        Ok(links.finish())
    }

    #[cfg(feature = "cbor")]
    pub(super) fn bootstrap_read_senml(
        &self,
        object: &dyn Object,
        target: Path,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let mut count = 0u32;
        visit_readable(object, target, true, |_, _| {
            count = count.checked_add(1).ok_or(Error::CapacityExceeded)?;
            Ok(())
        })?;
        let mut encoder =
            SenmlEncoder::new_prefixed(target, self.alternate_prefix(), None, count, out)?;
        visit_readable(object, target, true, |path, value| {
            encoder.push(SenmlRecord {
                path,
                time: None,
                value,
            })
        })?;
        encoder.finish()
    }

    #[cfg(feature = "json")]
    pub(super) fn bootstrap_read_senml_json(
        &self,
        object: &dyn Object,
        target: Path,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let mut count = 0usize;
        visit_readable(object, target, true, |_, _| {
            count = count.checked_add(1).ok_or(Error::CapacityExceeded)?;
            Ok(())
        })?;
        let mut encoder =
            JsonEncoder::new_prefixed(target, self.alternate_prefix(), None, count, out)?;
        visit_readable(object, target, true, |path, value| {
            encoder.push(JsonRecord {
                path,
                time: None,
                value,
            })
        })?;
        encoder.finish()
    }

    #[cfg(feature = "cbor")]
    pub(super) fn bootstrap_read_lwm2m_cbor(
        &self,
        object: &dyn Object,
        target: Path,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let mut count = 0u32;
        visit_readable(object, target, true, |_, _| {
            count = count.checked_add(1).ok_or(Error::CapacityExceeded)?;
            Ok(())
        })?;
        let mut encoder = crate::lwm2m_cbor::MapEncoder::new(count, out)?;
        visit_readable(object, target, true, |path, value| {
            encoder.push(crate::lwm2m_cbor::Record { path, value })
        })?;
        encoder.finish()
    }
}
