//! Allocation-free LwM2M TLV (`application/vnd.oma.lwm2m+tlv`, Core §7.5.5).
//!
//! The encoder writes into a caller-owned slice and back-patches the two possible
//! container levels in place. The decoder borrows leaf values directly from the input.

use crate::model::{DataType, ResourceValue};
use crate::{Error, Path};

const MAX_VALUE_LEN: usize = 0x00ff_ffff;
const RESERVED_HEADER_LEN: usize = 6;

/// The four values of the TLV Type field.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TlvType {
    /// An Object Instance containing Resource or Multiple Resource TLVs.
    ObjectInstance = 0,
    /// A Resource Instance nested inside a Multiple Resource TLV.
    ResourceInstance = 1,
    /// A Multiple Resource containing Resource Instance TLVs.
    MultipleResource = 2,
    /// A single Resource value.
    Resource = 3,
}

#[derive(Clone, Copy)]
struct Container {
    start: usize,
    kind: TlvType,
    id: u16,
}

/// Streaming TLV encoder over a caller-owned output buffer.
pub struct TlvEncoder<'a> {
    out: &'a mut [u8],
    len: usize,
    containers: [Option<Container>; 2],
    depth: usize,
}

impl<'a> TlvEncoder<'a> {
    /// Start an empty TLV document.
    pub fn new(out: &'a mut [u8]) -> Self {
        Self {
            out,
            len: 0,
            containers: [None; 2],
            depth: 0,
        }
    }

    /// Begin an Object Instance container.
    pub fn begin_object_instance(&mut self, id: u16) -> Result<(), Error> {
        if self.depth != 0 {
            return Err(Error::Malformed);
        }
        self.begin(TlvType::ObjectInstance, id)
    }

    /// Begin a Multiple Resource container.
    pub fn begin_multiple_resource(&mut self, id: u16) -> Result<(), Error> {
        if self.depth > 1 {
            return Err(Error::Malformed);
        }
        self.begin(TlvType::MultipleResource, id)
    }

    /// End the most recently opened container.
    pub fn end(&mut self) -> Result<(), Error> {
        let depth = self.depth.checked_sub(1).ok_or(Error::Malformed)?;
        let container = self.containers[depth].take().ok_or(Error::Malformed)?;
        let body_start = container
            .start
            .checked_add(RESERVED_HEADER_LEN)
            .ok_or(Error::CapacityExceeded)?;
        let value_len = self.len.checked_sub(body_start).ok_or(Error::Malformed)?;
        let mut header = [0u8; RESERVED_HEADER_LEN];
        let header_len = encode_header(container.kind, container.id, value_len, &mut header)?;
        let destination = container
            .start
            .checked_add(header_len)
            .ok_or(Error::CapacityExceeded)?;
        self.out.copy_within(body_start..self.len, destination);
        self.len -= RESERVED_HEADER_LEN - header_len;
        self.out[container.start..destination].copy_from_slice(&header[..header_len]);
        self.depth = depth;
        Ok(())
    }

    /// Append a Resource value.
    pub fn resource(&mut self, id: u16, value: ResourceValue<'_>) -> Result<(), Error> {
        if self.depth > 1 {
            return Err(Error::Malformed);
        }
        self.value(TlvType::Resource, id, value)
    }

    /// Append a Resource Instance value inside a Multiple Resource container.
    pub fn resource_instance(&mut self, id: u16, value: ResourceValue<'_>) -> Result<(), Error> {
        if self.depth == 0
            || self.containers[self.depth - 1].map(|container| container.kind)
                != Some(TlvType::MultipleResource)
        {
            return Err(Error::Malformed);
        }
        self.value(TlvType::ResourceInstance, id, value)
    }

    /// Finish the document and return its encoded length.
    pub fn finish(self) -> Result<usize, Error> {
        if self.depth == 0 {
            Ok(self.len)
        } else {
            Err(Error::Malformed)
        }
    }

    fn begin(&mut self, kind: TlvType, id: u16) -> Result<(), Error> {
        let slot = self
            .containers
            .get_mut(self.depth)
            .ok_or(Error::CapacityExceeded)?;
        let end = self
            .len
            .checked_add(RESERVED_HEADER_LEN)
            .ok_or(Error::CapacityExceeded)?;
        if end > self.out.len() {
            return Err(Error::BufferTooSmall);
        }
        *slot = Some(Container {
            start: self.len,
            kind,
            id,
        });
        self.out[self.len..end].fill(0);
        self.len = end;
        self.depth += 1;
        Ok(())
    }

    fn value(&mut self, kind: TlvType, id: u16, value: ResourceValue<'_>) -> Result<(), Error> {
        let mut scalar = [0u8; 8];
        let bytes = encode_value(value, &mut scalar);
        self.entry(kind, id, bytes)
    }

    fn entry(&mut self, kind: TlvType, id: u16, value: &[u8]) -> Result<(), Error> {
        let mut header = [0u8; RESERVED_HEADER_LEN];
        let header_len = encode_header(kind, id, value.len(), &mut header)?;
        let end = self
            .len
            .checked_add(header_len)
            .and_then(|end| end.checked_add(value.len()))
            .ok_or(Error::CapacityExceeded)?;
        if end > self.out.len() {
            return Err(Error::BufferTooSmall);
        }
        let value_start = self.len + header_len;
        self.out[self.len..value_start].copy_from_slice(&header[..header_len]);
        self.out[value_start..end].copy_from_slice(value);
        self.len = end;
        Ok(())
    }
}

fn encode_value<'a>(value: ResourceValue<'a>, scalar: &'a mut [u8; 8]) -> &'a [u8] {
    match value {
        ResourceValue::Str(value) | ResourceValue::CoreLink(value) => value.as_bytes(),
        ResourceValue::Opaque(value) => value,
        ResourceValue::Bool(value) => {
            scalar[0] = u8::from(value);
            &scalar[..1]
        }
        ResourceValue::Int(value) | ResourceValue::Time(value) => {
            let bytes = value.to_be_bytes();
            let start = if i8::try_from(value).is_ok() {
                7
            } else if i16::try_from(value).is_ok() {
                6
            } else if i32::try_from(value).is_ok() {
                4
            } else {
                0
            };
            scalar.copy_from_slice(&bytes);
            &scalar[start..]
        }
        ResourceValue::Uint(value) => {
            let bytes = value.to_be_bytes();
            let start = if u8::try_from(value).is_ok() {
                7
            } else if u16::try_from(value).is_ok() {
                6
            } else if u32::try_from(value).is_ok() {
                4
            } else {
                0
            };
            scalar.copy_from_slice(&bytes);
            &scalar[start..]
        }
        ResourceValue::Float(value) => {
            scalar.copy_from_slice(&value.to_bits().to_be_bytes());
            scalar
        }
        ResourceValue::ObjLink { object, instance } => {
            scalar[..2].copy_from_slice(&object.to_be_bytes());
            scalar[2..4].copy_from_slice(&instance.to_be_bytes());
            &scalar[..4]
        }
    }
}

fn encode_header(
    kind: TlvType,
    id: u16,
    len: usize,
    out: &mut [u8; RESERVED_HEADER_LEN],
) -> Result<usize, Error> {
    if len > MAX_VALUE_LEN {
        return Err(Error::CapacityExceeded);
    }
    let id16 = id > u8::MAX as u16;
    let (length_kind, length_bytes) = if len <= 7 {
        (0u8, 0usize)
    } else if len <= u8::MAX as usize {
        (1, 1)
    } else if len <= u16::MAX as usize {
        (2, 2)
    } else {
        (3, 3)
    };
    out[0] = ((kind as u8) << 6)
        | (u8::from(id16) << 5)
        | (length_kind << 3)
        | if length_bytes == 0 { len as u8 } else { 0 };
    let mut pos = 1;
    if id16 {
        out[pos..pos + 2].copy_from_slice(&id.to_be_bytes());
        pos += 2;
    } else {
        out[pos] = id as u8;
        pos += 1;
    }
    for shift in (0..length_bytes).rev() {
        out[pos] = ((len >> (shift * 8)) & 0xff) as u8;
        pos += 1;
    }
    Ok(pos)
}

/// One decoded leaf TLV. The object model supplies the value's LwM2M type.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TlvRecord<'a> {
    /// Resolved absolute resource or resource-instance path.
    pub path: Path,
    /// Raw TLV value bytes.
    pub value: &'a [u8],
}

impl<'a> TlvRecord<'a> {
    /// Decode the raw bytes according to a resource definition.
    pub fn value_as(self, ty: DataType) -> Result<ResourceValue<'a>, Error> {
        decode_value(self.value, ty)
    }
}

#[derive(Clone, Copy)]
enum Context {
    Target(Path),
    Instance(Path),
    Multiple(Path, Option<u16>),
}

#[derive(Clone, Copy)]
struct Frame {
    end: usize,
    context: Context,
}

/// Depth-first streaming decoder for a TLV payload rooted at an operation target.
pub struct TlvDecoder<'a> {
    input: &'a [u8],
    pos: usize,
    frames: [Option<Frame>; 3],
    depth: usize,
    ended: bool,
}

impl<'a> TlvDecoder<'a> {
    /// Begin decoding TLVs relative to `target`.
    pub fn new(target: Path, input: &'a [u8]) -> Result<Self, Error> {
        if target.depth() == 0 || input.is_empty() {
            return Err(Error::Malformed);
        }
        Ok(Self {
            input,
            pos: 0,
            frames: [
                Some(Frame {
                    end: input.len(),
                    context: Context::Target(target),
                }),
                None,
                None,
            ],
            depth: 1,
            ended: false,
        })
    }

    /// Decode the next leaf record.
    pub fn next_record(&mut self) -> Result<Option<TlvRecord<'a>>, Error> {
        if self.ended {
            return Ok(None);
        }
        loop {
            while self.depth > 0 {
                let frame = self.frames[self.depth - 1].ok_or(Error::Malformed)?;
                if self.pos < frame.end {
                    break;
                }
                if self.pos != frame.end {
                    return Err(Error::Malformed);
                }
                self.depth -= 1;
                self.frames[self.depth] = None;
            }
            if self.depth == 0 {
                self.ended = true;
                return Ok(None);
            }

            let frame = self.frames[self.depth - 1].ok_or(Error::Malformed)?;
            let (kind, id, value_start, value_end) = parse_header(self.input, self.pos, frame.end)?;
            self.pos = value_end;
            match (frame.context, kind) {
                (Context::Target(target), TlvType::ObjectInstance) if target.depth() == 1 => {
                    let instance = Path::from_ids(&[target.object().ok_or(Error::Malformed)?, id])?;
                    self.enter(value_start, value_end, Context::Instance(instance))?;
                }
                (Context::Target(target), TlvType::Resource)
                    if target.depth() == 2 || target.depth() == 3 =>
                {
                    let path = if target.depth() == 2 {
                        target.child(id)?
                    } else if target.resource() == Some(id) {
                        target
                    } else {
                        return Err(Error::Malformed);
                    };
                    return Ok(Some(TlvRecord {
                        path,
                        value: &self.input[value_start..value_end],
                    }));
                }
                (Context::Target(target), TlvType::MultipleResource)
                    if target.depth() == 2 || target.depth() == 3 =>
                {
                    let path = if target.depth() == 2 {
                        target.child(id)?
                    } else if target.resource() == Some(id) {
                        target
                    } else {
                        return Err(Error::Malformed);
                    };
                    self.enter(value_start, value_end, Context::Multiple(path, None))?;
                }
                (Context::Target(target), TlvType::MultipleResource) if target.depth() == 4 => {
                    let resource = target.parent();
                    if resource.resource() != Some(id) {
                        return Err(Error::Malformed);
                    }
                    self.enter(
                        value_start,
                        value_end,
                        Context::Multiple(resource, target.resource_instance()),
                    )?;
                }
                (Context::Target(target), TlvType::ResourceInstance) if target.depth() == 4 => {
                    if target.resource_instance() != Some(id) {
                        return Err(Error::Malformed);
                    }
                    return Ok(Some(TlvRecord {
                        path: target,
                        value: &self.input[value_start..value_end],
                    }));
                }
                (Context::Instance(instance), TlvType::Resource) => {
                    return Ok(Some(TlvRecord {
                        path: instance.child(id)?,
                        value: &self.input[value_start..value_end],
                    }));
                }
                (Context::Instance(instance), TlvType::MultipleResource) => {
                    self.enter(
                        value_start,
                        value_end,
                        Context::Multiple(instance.child(id)?, None),
                    )?;
                }
                (Context::Multiple(resource, selected), TlvType::ResourceInstance)
                    if selected.is_none_or(|wanted| wanted == id) =>
                {
                    return Ok(Some(TlvRecord {
                        path: resource.child(id)?,
                        value: &self.input[value_start..value_end],
                    }));
                }
                _ => return Err(Error::Malformed),
            }
        }
    }

    /// Finish the payload, rejecting unread or malformed TLVs.
    pub fn finish(mut self) -> Result<(), Error> {
        while self.next_record()?.is_some() {}
        Ok(())
    }

    fn enter(&mut self, start: usize, end: usize, context: Context) -> Result<(), Error> {
        let slot = self
            .frames
            .get_mut(self.depth)
            .ok_or(Error::CapacityExceeded)?;
        *slot = Some(Frame { end, context });
        self.depth += 1;
        self.pos = start;
        Ok(())
    }
}

fn parse_header(
    input: &[u8],
    start: usize,
    limit: usize,
) -> Result<(TlvType, u16, usize, usize), Error> {
    let header = *input.get(start).ok_or(Error::Malformed)?;
    // `header >> 6` on a u8 yields 0..=3, so the last arm is the `3` case rather than a
    // wildcard over impossible values. Written this way the function has no panic path at
    // all, which on a Cortex-M is the difference between a rejected frame and a reset.
    let kind = match header >> 6 {
        0 => TlvType::ObjectInstance,
        1 => TlvType::ResourceInstance,
        2 => TlvType::MultipleResource,
        _ => TlvType::Resource,
    };
    let mut pos = start + 1;
    let id = if header & 0x20 != 0 {
        let bytes: [u8; 2] = input
            .get(pos..pos + 2)
            .ok_or(Error::Malformed)?
            .try_into()
            .map_err(|_| Error::Malformed)?;
        pos += 2;
        u16::from_be_bytes(bytes)
    } else {
        let id = u16::from(*input.get(pos).ok_or(Error::Malformed)?);
        pos += 1;
        id
    };
    let length_bytes = usize::from((header >> 3) & 0x03);
    let len = if length_bytes == 0 {
        usize::from(header & 0x07)
    } else {
        let mut len = 0usize;
        for byte in input.get(pos..pos + length_bytes).ok_or(Error::Malformed)? {
            len = (len << 8) | usize::from(*byte);
        }
        pos += length_bytes;
        len
    };
    let end = pos.checked_add(len).ok_or(Error::CapacityExceeded)?;
    if end > limit || end > input.len() {
        return Err(Error::Malformed);
    }
    Ok((kind, id, pos, end))
}

fn decode_value(value: &[u8], ty: DataType) -> Result<ResourceValue<'_>, Error> {
    match ty {
        DataType::String => Ok(ResourceValue::Str(
            core::str::from_utf8(value).map_err(|_| Error::Malformed)?,
        )),
        DataType::CoreLink => Ok(ResourceValue::CoreLink(
            core::str::from_utf8(value).map_err(|_| Error::Malformed)?,
        )),
        DataType::Opaque => Ok(ResourceValue::Opaque(value)),
        DataType::Boolean => match value {
            [0] => Ok(ResourceValue::Bool(false)),
            [1] => Ok(ResourceValue::Bool(true)),
            _ => Err(Error::Malformed),
        },
        DataType::Integer => Ok(ResourceValue::Int(decode_signed(value)?)),
        DataType::Time => Ok(ResourceValue::Time(decode_signed(value)?)),
        DataType::Unsigned => Ok(ResourceValue::Uint(decode_unsigned(value)?)),
        DataType::Float => match value {
            [a, b, c, d] => {
                Ok(ResourceValue::Float(
                    f32::from_bits(u32::from_be_bytes([*a, *b, *c, *d])) as f64,
                ))
            }
            [a, b, c, d, e, f, g, h] => {
                Ok(ResourceValue::Float(f64::from_bits(u64::from_be_bytes([
                    *a, *b, *c, *d, *e, *f, *g, *h,
                ]))))
            }
            _ => Err(Error::Malformed),
        },
        DataType::ObjLink => {
            let [a, b, c, d] = value else {
                return Err(Error::Malformed);
            };
            Ok(ResourceValue::ObjLink {
                object: u16::from_be_bytes([*a, *b]),
                instance: u16::from_be_bytes([*c, *d]),
            })
        }
        DataType::None => Err(Error::TypeMismatch),
    }
}

fn decode_signed(value: &[u8]) -> Result<i64, Error> {
    let fill = value
        .first()
        .map_or(0, |byte| if byte & 0x80 == 0 { 0 } else { 0xff });
    let mut bytes = [fill; 8];
    let start = 8usize.checked_sub(value.len()).ok_or(Error::Malformed)?;
    if !matches!(value.len(), 1 | 2 | 4 | 8) {
        return Err(Error::Malformed);
    }
    bytes[start..].copy_from_slice(value);
    Ok(i64::from_be_bytes(bytes))
}

fn decode_unsigned(value: &[u8]) -> Result<u64, Error> {
    if !matches!(value.len(), 1 | 2 | 4 | 8) {
        return Err(Error::Malformed);
    }
    let mut bytes = [0u8; 8];
    let start = 8 - value.len();
    bytes[start..].copy_from_slice(value);
    Ok(u64::from_be_bytes(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(text: &str) -> Path {
        Path::parse(text).unwrap()
    }

    #[test]
    fn all_nine_types_round_trip_with_nested_and_sixteen_bit_ids() -> Result<(), Error> {
        let values = [
            ResourceValue::Str("slim2m"),
            ResourceValue::Int(i64::MIN),
            ResourceValue::Uint(u64::MAX),
            ResourceValue::Float(22.4),
            ResourceValue::Bool(true),
            ResourceValue::Opaque(b"\x00\xff"),
            ResourceValue::Time(1_367_491_215),
            ResourceValue::ObjLink {
                object: 66,
                instance: 1,
            },
            ResourceValue::CoreLink("</3/0/9>;gt=23"),
        ];
        let types = [
            DataType::String,
            DataType::Integer,
            DataType::Unsigned,
            DataType::Float,
            DataType::Boolean,
            DataType::Opaque,
            DataType::Time,
            DataType::ObjLink,
            DataType::CoreLink,
        ];
        let mut bytes = [0u8; 256];
        let mut encoder = TlvEncoder::new(&mut bytes);
        encoder.begin_object_instance(300)?;
        for (id, value) in values.iter().copied().enumerate() {
            encoder.resource(id as u16, value)?;
        }
        encoder.end()?;
        let len = encoder.finish()?;

        let mut decoder = TlvDecoder::new(path("/3"), &bytes[..len])?;
        for (expected, ty) in values.iter().zip(types) {
            let record = decoder.next_record()?.ok_or(Error::Malformed)?;
            assert_eq!(record.path.instance(), Some(300));
            assert_eq!(record.value_as(ty)?, *expected);
        }
        assert_eq!(decoder.next_record()?, None);
        decoder.finish()
    }

    #[test]
    fn int_651_sample_decodes_at_device_instance_depth() -> Result<(), Error> {
        let sample = [
            0xc4, 0x0d, 0x51, 0x82, 0x42, 0x8f, 0xc6, 0x0e, b'+', b'0', b'2', b':', b'0', b'0',
            0xc8, 0x0f, 0x0c, b'E', b'u', b'r', b'o', b'p', b'e', b'/', b'P', b'a', b'r', b'i',
            b's',
        ];
        let mut decoder = TlvDecoder::new(path("/3/0"), &sample)?;
        let time = decoder.next_record()?.ok_or(Error::Malformed)?;
        assert_eq!(time.path, path("/3/0/13"));
        assert_eq!(
            time.value_as(DataType::Time)?,
            ResourceValue::Time(1_367_491_215)
        );
        let offset = decoder.next_record()?.ok_or(Error::Malformed)?;
        assert_eq!(
            offset.value_as(DataType::String)?,
            ResourceValue::Str("+02:00")
        );
        let timezone = decoder.next_record()?.ok_or(Error::Malformed)?;
        assert_eq!(
            timezone.value_as(DataType::String)?,
            ResourceValue::Str("Europe/Paris")
        );
        decoder.finish()
    }

    #[test]
    fn multiple_resource_nesting_matches_the_specs_device_example() {
        let sample = [0x86, 0x06, 0x41, 0x00, 0x01, 0x41, 0x01, 0x05];
        let mut decoder = TlvDecoder::new(path("/3/0"), &sample).unwrap();
        let first = decoder.next_record().unwrap().unwrap();
        assert_eq!(first.path, path("/3/0/6/0"));
        assert_eq!(
            first.value_as(DataType::Integer).unwrap(),
            ResourceValue::Int(1)
        );
        let second = decoder.next_record().unwrap().unwrap();
        assert_eq!(second.path, path("/3/0/6/1"));
        assert_eq!(
            second.value_as(DataType::Integer).unwrap(),
            ResourceValue::Int(5)
        );
        decoder.finish().unwrap();
    }

    #[test]
    fn malformed_lengths_and_illegal_nesting_are_rejected() {
        assert!(TlvDecoder::new(path("/3/0"), &[0xc8, 0x00, 0x20]).is_ok());
        let mut truncated = TlvDecoder::new(path("/3/0"), &[0xc8, 0x00, 0x20]).unwrap();
        assert_eq!(truncated.next_record(), Err(Error::Malformed));

        let mut wrong = TlvDecoder::new(path("/3"), &[0xc1, 0x00, 0x01]).unwrap();
        assert_eq!(wrong.next_record(), Err(Error::Malformed));
    }
}
