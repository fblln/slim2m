//! LwM2M CBOR maps (Core §7.5.4), streamed without allocation.

use minicbor::data::Type;
use minicbor::decode::Decoder;
use minicbor::encode::write::Cursor;
use minicbor::Encoder;

use crate::model::{DataType, ResourceValue};
use crate::{Error, Path};

/// One record for encoding.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Record<'a> {
    /// Absolute LwM2M path.
    pub path: Path,
    /// Resource value.
    pub value: ResourceValue<'a>,
}

/// Encode records using the valid flat-map form `{[Object, Instance, Resource]: value}`.
pub fn encode(records: &[Record<'_>], out: &mut [u8]) -> Result<usize, Error> {
    let count = records
        .len()
        .try_into()
        .map_err(|_| Error::CapacityExceeded)?;
    let mut encoder = MapEncoder::new(count, out)?;
    for record in records {
        encoder.push(*record)?;
    }
    encoder.finish()
}

/// Streaming encoder for records read from a live Object model.
pub struct MapEncoder<'a> {
    encoder: Encoder<Cursor<&'a mut [u8]>>,
    remaining: u32,
}

impl<'a> MapEncoder<'a> {
    /// Start a definite-length map.
    pub fn new(record_count: u32, out: &'a mut [u8]) -> Result<Self, Error> {
        let mut encoder = Encoder::new(Cursor::new(out));
        encoder
            .map(record_count as u64)
            .map_err(|_| Error::BufferTooSmall)?;
        Ok(Self {
            encoder,
            remaining: record_count,
        })
    }

    /// Append one absolute path/value pair.
    pub fn push(&mut self, record: Record<'_>) -> Result<(), Error> {
        if self.remaining == 0 || record.path == Path::ROOT {
            return Err(Error::Malformed);
        }
        self.encoder
            .array(record.path.depth() as u64)
            .map_err(|_| Error::BufferTooSmall)?;
        for id in record.path.ids() {
            self.encoder.u16(*id).map_err(|_| Error::BufferTooSmall)?;
        }
        encode_value(&mut self.encoder, record.value)?;
        self.remaining -= 1;
        Ok(())
    }

    /// Finish after exactly the declared number of records.
    pub fn finish(self) -> Result<usize, Error> {
        if self.remaining == 0 {
            Ok(self.encoder.writer().position())
        } else {
            Err(Error::Malformed)
        }
    }
}

/// Type-neutral decoded CBOR scalar.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Value<'a> {
    /// Unsigned integer.
    Unsigned(u64),
    /// Signed integer.
    Signed(i64),
    /// Floating-point number.
    Float(f64),
    /// Boolean.
    Bool(bool),
    /// Text string.
    Text(&'a str),
    /// Byte string.
    Bytes(&'a [u8]),
}

/// One flattened record from either flat-array or nested-map syntax.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct DecodedRecord<'a> {
    /// Absolute path resolved from all enclosing map keys.
    pub path: Path,
    /// Raw CBOR scalar.
    pub value: Value<'a>,
}

impl<'a> DecodedRecord<'a> {
    /// Interpret the scalar using the Resource definition.
    pub fn value_as(self, ty: DataType) -> Result<ResourceValue<'a>, Error> {
        match (ty, self.value) {
            (DataType::Boolean, Value::Bool(value)) => Ok(ResourceValue::Bool(value)),
            (DataType::Integer, Value::Signed(value)) => Ok(ResourceValue::Int(value)),
            (DataType::Integer, Value::Unsigned(value)) => value
                .try_into()
                .map(ResourceValue::Int)
                .map_err(|_| Error::TypeMismatch),
            (DataType::Unsigned, Value::Unsigned(value)) => Ok(ResourceValue::Uint(value)),
            (DataType::Float, Value::Float(value)) => Ok(ResourceValue::Float(value)),
            (DataType::Float, Value::Signed(value)) => Ok(ResourceValue::Float(value as f64)),
            (DataType::Float, Value::Unsigned(value)) => Ok(ResourceValue::Float(value as f64)),
            (DataType::String, Value::Text(value)) => Ok(ResourceValue::Str(value)),
            (DataType::Opaque, Value::Bytes(value)) => Ok(ResourceValue::Opaque(value)),
            (DataType::Time, Value::Signed(value)) => Ok(ResourceValue::Time(value)),
            (DataType::Time, Value::Unsigned(value)) => value
                .try_into()
                .map(ResourceValue::Time)
                .map_err(|_| Error::TypeMismatch),
            (DataType::ObjLink, Value::Text(value)) => {
                let (object, instance) = parse_objlink(value)?;
                Ok(ResourceValue::ObjLink { object, instance })
            }
            (DataType::CoreLink, Value::Text(value)) => Ok(ResourceValue::CoreLink(value)),
            _ => Err(Error::TypeMismatch),
        }
    }
}

#[derive(Clone, Copy)]
struct Frame {
    base: Path,
    remaining: Option<u64>,
}

const EMPTY_FRAME: Frame = Frame {
    base: Path::ROOT,
    remaining: Some(0),
};

/// Streaming decoder accepting definite/indefinite maps and scalar/array IDs.
pub struct MapDecoder<'a> {
    decoder: Decoder<'a>,
    frames: [Frame; 5],
    depth: usize,
}

impl<'a> MapDecoder<'a> {
    /// Begin decoding a top-level LwM2M CBOR map.
    pub fn new(payload: &'a [u8]) -> Result<Self, Error> {
        let mut decoder = Decoder::new(payload);
        let remaining = decoder.map().map_err(|_| Error::Malformed)?;
        let mut frames = [EMPTY_FRAME; 5];
        frames[0] = Frame {
            base: Path::ROOT,
            remaining,
        };
        Ok(Self {
            decoder,
            frames,
            depth: 1,
        })
    }

    /// Return the next flattened scalar record.
    pub fn next_record(&mut self) -> Result<Option<DecodedRecord<'a>>, Error> {
        loop {
            if self.depth == 0 {
                return Ok(None);
            }
            let frame = self.frames[self.depth - 1];
            if frame.remaining == Some(0)
                || (frame.remaining.is_none()
                    && self.decoder.datatype().map_err(|_| Error::Malformed)? == Type::Break)
            {
                if frame.remaining.is_none() {
                    self.decoder.skip().map_err(|_| Error::Malformed)?;
                }
                self.depth -= 1;
                continue;
            }
            if let Some(remaining) = self.frames[self.depth - 1].remaining.as_mut() {
                *remaining -= 1;
            }
            let path = self.decode_id(frame.base)?;
            match self.decoder.datatype().map_err(|_| Error::Malformed)? {
                Type::Map | Type::MapIndef => {
                    if self.depth == self.frames.len() {
                        return Err(Error::Malformed);
                    }
                    let remaining = self.decoder.map().map_err(|_| Error::Malformed)?;
                    self.frames[self.depth] = Frame {
                        base: path,
                        remaining,
                    };
                    self.depth += 1;
                }
                _ => {
                    let value = decode_value(&mut self.decoder)?;
                    return Ok(Some(DecodedRecord { path, value }));
                }
            }
        }
    }

    /// Reject unread entries and trailing bytes.
    pub fn finish(mut self) -> Result<(), Error> {
        if self.next_record()?.is_none() && self.decoder.position() == self.decoder.input().len() {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }

    fn decode_id(&mut self, base: Path) -> Result<Path, Error> {
        match self.decoder.datatype().map_err(|_| Error::Malformed)? {
            Type::U8 | Type::U16 | Type::U32 | Type::U64 => {
                let id = self
                    .decoder
                    .u64()
                    .map_err(|_| Error::Malformed)?
                    .try_into()
                    .map_err(|_| Error::Malformed)?;
                base.child(id)
            }
            Type::Array | Type::ArrayIndef => {
                let remaining = self.decoder.array().map_err(|_| Error::Malformed)?;
                let mut path = base;
                match remaining {
                    Some(0) => return Err(Error::Malformed),
                    Some(count) => {
                        for _ in 0..count {
                            let id = self
                                .decoder
                                .u64()
                                .map_err(|_| Error::Malformed)?
                                .try_into()
                                .map_err(|_| Error::Malformed)?;
                            path = path.child(id)?;
                        }
                    }
                    None => {
                        let mut any = false;
                        while self.decoder.datatype().map_err(|_| Error::Malformed)? != Type::Break
                        {
                            any = true;
                            let id = self
                                .decoder
                                .u64()
                                .map_err(|_| Error::Malformed)?
                                .try_into()
                                .map_err(|_| Error::Malformed)?;
                            path = path.child(id)?;
                        }
                        self.decoder.skip().map_err(|_| Error::Malformed)?;
                        if !any {
                            return Err(Error::Malformed);
                        }
                    }
                }
                Ok(path)
            }
            _ => Err(Error::Malformed),
        }
    }
}

fn encode_value<W: minicbor::encode::Write>(
    encoder: &mut Encoder<W>,
    value: ResourceValue<'_>,
) -> Result<(), Error> {
    let result = match value {
        ResourceValue::Bool(value) => encoder.bool(value),
        ResourceValue::Int(value) | ResourceValue::Time(value) => encoder.i64(value),
        ResourceValue::Uint(value) => encoder.u64(value),
        ResourceValue::Float(value) => encoder.f64(value),
        ResourceValue::Str(value) | ResourceValue::CoreLink(value) => encoder.str(value),
        ResourceValue::Opaque(value) => encoder.bytes(value),
        ResourceValue::ObjLink { object, instance } => {
            let mut out = [0u8; 11];
            let len = write_objlink(object, instance, &mut out);
            let text = core::str::from_utf8(&out[..len]).map_err(|_| Error::Malformed)?;
            encoder.str(text)
        }
    };
    result.map(|_| ()).map_err(|_| Error::BufferTooSmall)
}

fn decode_value<'a>(decoder: &mut Decoder<'a>) -> Result<Value<'a>, Error> {
    match decoder.datatype().map_err(|_| Error::Malformed)? {
        Type::U8 | Type::U16 | Type::U32 | Type::U64 => decoder
            .u64()
            .map(Value::Unsigned)
            .map_err(|_| Error::Malformed),
        Type::I8 | Type::I16 | Type::I32 | Type::I64 | Type::Int => decoder
            .i64()
            .map(Value::Signed)
            .map_err(|_| Error::Malformed),
        Type::F16 | Type::F32 | Type::F64 => decoder
            .f64()
            .map(Value::Float)
            .map_err(|_| Error::Malformed),
        Type::Bool => decoder
            .bool()
            .map(Value::Bool)
            .map_err(|_| Error::Malformed),
        Type::String => decoder.str().map(Value::Text).map_err(|_| Error::Malformed),
        Type::Bytes => decoder
            .bytes()
            .map(Value::Bytes)
            .map_err(|_| Error::Malformed),
        _ => Err(Error::TypeMismatch),
    }
}

fn parse_objlink(text: &str) -> Result<(u16, u16), Error> {
    let (object, instance) = text.split_once(':').ok_or(Error::Malformed)?;
    Ok((
        object.parse().map_err(|_| Error::Malformed)?,
        instance.parse().map_err(|_| Error::Malformed)?,
    ))
}

fn write_objlink(object: u16, instance: u16, out: &mut [u8; 11]) -> usize {
    let mut used = write_u16(object, out, 0);
    out[used] = b':';
    used += 1;
    write_u16(instance, out, used)
}

fn write_u16(mut value: u16, out: &mut [u8; 11], start: usize) -> usize {
    let mut digits = [0u8; 5];
    let mut count = 0;
    loop {
        digits[count] = b'0' + (value % 10) as u8;
        value /= 10;
        count += 1;
        if value == 0 {
            break;
        }
    }
    let mut used = start;
    while count > 0 {
        count -= 1;
        out[used] = digits[count];
        used += 1;
    }
    used
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(value: &str) -> Path {
        Path::parse(value).unwrap()
    }

    #[test]
    fn single_resource_spec_example_and_nested_equivalent_decode() {
        let flat = [
            0xa1, 0x83, 0x03, 0x00, 0x00, 0x74, b'O', b'p', b'e', b'n', b' ', b'M', b'o', b'b',
            b'i', b'l', b'e', b' ', b'A', b'l', b'l', b'i', b'a', b'n', b'c', b'e',
        ];
        let nested = [
            0xa1, 0x03, 0xa1, 0x00, 0xa1, 0x00, 0x74, b'O', b'p', b'e', b'n', b' ', b'M', b'o',
            b'b', b'i', b'l', b'e', b' ', b'A', b'l', b'l', b'i', b'a', b'n', b'c', b'e',
        ];
        for payload in [&flat[..], &nested[..]] {
            let mut decoder = MapDecoder::new(payload).unwrap();
            let record = decoder.next_record().unwrap().unwrap();
            assert_eq!(record.path, path("/3/0/0"));
            assert_eq!(
                record.value_as(DataType::String).unwrap(),
                ResourceValue::Str("Open Mobile Alliance")
            );
            decoder.finish().unwrap();
        }
    }

    #[test]
    fn all_nine_types_round_trip_in_flat_maps() {
        let records = [
            Record {
                path: path("/3/0/0"),
                value: ResourceValue::Str("slim2m"),
            },
            Record {
                path: path("/3/0/1"),
                value: ResourceValue::Int(-1),
            },
            Record {
                path: path("/3/0/2"),
                value: ResourceValue::Uint(2),
            },
            Record {
                path: path("/3/0/3"),
                value: ResourceValue::Float(3.5),
            },
            Record {
                path: path("/3/0/4"),
                value: ResourceValue::Bool(true),
            },
            Record {
                path: path("/3/0/5"),
                value: ResourceValue::Opaque(b"\0\xff"),
            },
            Record {
                path: path("/3/0/6"),
                value: ResourceValue::Time(7),
            },
            Record {
                path: path("/3/0/7"),
                value: ResourceValue::ObjLink {
                    object: 66,
                    instance: 1,
                },
            },
            Record {
                path: path("/3/0/8"),
                value: ResourceValue::CoreLink("</3/0>"),
            },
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
        let mut out = [0u8; 256];
        let len = encode(&records, &mut out).unwrap();
        let mut decoder = MapDecoder::new(&out[..len]).unwrap();
        for (record, ty) in records.into_iter().zip(types) {
            let decoded = decoder.next_record().unwrap().unwrap();
            assert_eq!(decoded.path, record.path);
            assert_eq!(decoded.value_as(ty).unwrap(), record.value);
        }
        decoder.finish().unwrap();
    }

    #[test]
    fn multiple_resource_spec_example_decodes() {
        let payload = [0xa1, 0x83, 0x03, 0x00, 0x06, 0xa2, 0x00, 0x01, 0x01, 0x05];
        let mut decoder = MapDecoder::new(&payload).unwrap();
        assert_eq!(
            decoder.next_record().unwrap().unwrap(),
            DecodedRecord {
                path: path("/3/0/6/0"),
                value: Value::Unsigned(1)
            }
        );
        assert_eq!(
            decoder.next_record().unwrap().unwrap(),
            DecodedRecord {
                path: path("/3/0/6/1"),
                value: Value::Unsigned(5)
            }
        );
        decoder.finish().unwrap();
    }

    #[test]
    fn multiple_object_instances_and_composite_spec_examples_decode() {
        let multiple_instances = [
            0xa1, 0x01, 0xa2, 0x00, 0xa7, 0x00, 0x18, 0x65, 0x01, 0x1a, 0x00, 0x01, 0x51, 0x80,
            0x02, 0x19, 0x01, 0x2c, 0x03, 0x19, 0x17, 0x70, 0x05, 0x1a, 0x00, 0x01, 0x51, 0x80,
            0x06, 0xf5, 0x07, 0x61, b'U', 0x01, 0xa7, 0x00, 0x18, 0x66, 0x01, 0x1a, 0x00, 0x01,
            0x51, 0x80, 0x02, 0x19, 0x02, 0x58, 0x03, 0x19, 0x17, 0x70, 0x05, 0x1a, 0x00, 0x01,
            0x51, 0x80, 0x06, 0xf4, 0x07, 0x61, b'U',
        ];
        let mut decoder = MapDecoder::new(&multiple_instances).unwrap();
        let mut count = 0;
        let mut saw_second_binding = false;
        while let Some(record) = decoder.next_record().unwrap() {
            count += 1;
            if record.path == path("/1/1/7") {
                assert_eq!(record.value, Value::Text("U"));
                saw_second_binding = true;
            }
        }
        decoder.finish().unwrap();
        assert_eq!(count, 14);
        assert!(saw_second_binding);

        let composite = [
            0xa2, 0x82, 0x03, 0x00, 0xa2, 0x00, 0x74, b'O', b'p', b'e', b'n', b' ', b'M', b'o',
            b'b', b'i', b'l', b'e', b' ', b'A', b'l', b'l', b'i', b'a', b'n', b'c', b'e', 0x09,
            0x18, 0x64, 0x83, 0x01, 0x00, 0x01, 0x1a, 0x00, 0x01, 0x51, 0x80,
        ];
        let mut decoder = MapDecoder::new(&composite).unwrap();
        assert_eq!(decoder.next_record().unwrap().unwrap().path, path("/3/0/0"));
        assert_eq!(decoder.next_record().unwrap().unwrap().path, path("/3/0/9"));
        assert_eq!(decoder.next_record().unwrap().unwrap().path, path("/1/0/1"));
        decoder.finish().unwrap();
    }

    #[test]
    fn indefinite_maps_and_id_arrays_decode() {
        // {_ [3,0,0]: "x"} with both containers indefinite.
        let payload = [0xbf, 0x9f, 0x03, 0x00, 0x00, 0xff, 0x61, b'x', 0xff];
        let mut decoder = MapDecoder::new(&payload).unwrap();
        assert_eq!(
            decoder.next_record().unwrap().unwrap(),
            DecodedRecord {
                path: path("/3/0/0"),
                value: Value::Text("x")
            }
        );
        decoder.finish().unwrap();
    }
}
