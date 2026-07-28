//! SenML CBOR records for LwM2M (§7.5.7).
//!
//! The wire format cannot distinguish every LwM2M type: Integer, Unsigned and Time all
//! use SenML's numeric value, while String and CoRE Link both use its string value.
//! [`DecodedRecord::value_as`] therefore applies the target resource's [`DataType`] after
//! decoding the path. This mirrors Write processing, where the object model is the type
//! authority.

use minicbor::data::Type;
use minicbor::decode::Decoder;
use minicbor::encode::{write::Cursor, Encoder};

use crate::model::{DataType, ResourceValue};
use crate::{Error, Path};

/// One resolved record ready to encode.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct SenmlRecord<'a> {
    /// Absolute LwM2M path of the resource or resource instance.
    pub path: Path,
    /// Absolute representation time in seconds since the Unix epoch.
    pub time: Option<f64>,
    /// Resource value.
    pub value: ResourceValue<'a>,
}

/// A decoded SenML value before the object model supplies its LwM2M type.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum SenmlValue<'a> {
    /// Non-negative integer carried by SenML's numeric-value field.
    Unsigned(u64),
    /// Negative integer carried by SenML's numeric-value field.
    Signed(i64),
    /// Floating-point numeric value.
    Float(f64),
    /// Boolean value.
    Bool(bool),
    /// UTF-8 string value.
    String(&'a str),
    /// Byte-string data value.
    Opaque(&'a [u8]),
    /// LwM2M's `"vlo"` extension for Object Links.
    ObjLink {
        /// Target object ID.
        object: u16,
        /// Target instance ID.
        instance: u16,
    },
}

/// A decoded record with Base Name and Base Time already resolved.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct DecodedRecord<'a> {
    /// Absolute LwM2M path after Base Name and Name resolution.
    pub path: Path,
    /// Absolute time after adding Base Time and Time.
    pub time: Option<f64>,
    /// Wire value. Use [`DecodedRecord::value_as`] with the resource definition.
    pub value: SenmlValue<'a>,
}

impl<'a> DecodedRecord<'a> {
    /// Interpret the wire value as the target resource's LwM2M data type.
    pub fn value_as(self, ty: DataType) -> Result<ResourceValue<'a>, Error> {
        match (ty, self.value) {
            (DataType::String, SenmlValue::String(v)) => Ok(ResourceValue::Str(v)),
            (DataType::CoreLink, SenmlValue::String(v)) => Ok(ResourceValue::CoreLink(v)),
            (DataType::Integer, SenmlValue::Signed(v)) => Ok(ResourceValue::Int(v)),
            (DataType::Integer, SenmlValue::Unsigned(v)) if v <= i64::MAX as u64 => {
                Ok(ResourceValue::Int(v as i64))
            }
            (DataType::Unsigned, SenmlValue::Unsigned(v)) => Ok(ResourceValue::Uint(v)),
            (DataType::Float, SenmlValue::Float(v)) => Ok(ResourceValue::Float(v)),
            (DataType::Float, SenmlValue::Signed(v)) => Ok(ResourceValue::Float(v as f64)),
            (DataType::Float, SenmlValue::Unsigned(v)) => Ok(ResourceValue::Float(v as f64)),
            (DataType::Boolean, SenmlValue::Bool(v)) => Ok(ResourceValue::Bool(v)),
            (DataType::Opaque, SenmlValue::Opaque(v)) => Ok(ResourceValue::Opaque(v)),
            (DataType::Time, SenmlValue::Signed(v)) => Ok(ResourceValue::Time(v)),
            (DataType::Time, SenmlValue::Unsigned(v)) if v <= i64::MAX as u64 => {
                Ok(ResourceValue::Time(v as i64))
            }
            (DataType::ObjLink, SenmlValue::ObjLink { object, instance }) => {
                Ok(ResourceValue::ObjLink { object, instance })
            }
            _ => Err(Error::TypeMismatch),
        }
    }
}

/// Encode records as a SenML CBOR pack.
///
/// `base_name` is emitted on the first record and stripped from each record's Name.
/// Every record must be inside that base path. `base_time`, when present, is likewise
/// emitted once and each record carries a relative Time.
pub fn encode(
    base_name: Path,
    base_time: Option<f64>,
    records: &[SenmlRecord<'_>],
    out: &mut [u8],
) -> Result<usize, Error> {
    let mut encoder = SenmlEncoder::new(
        base_name,
        base_time,
        records
            .len()
            .try_into()
            .map_err(|_| Error::CapacityExceeded)?,
        out,
    )?;
    for record in records {
        encoder.push(*record)?;
    }
    encoder.finish()
}

/// Streaming SenML encoder for callers whose records come from a live object model.
///
/// The record count is supplied up front because a CBOR array carries its length. Records
/// can then be read and emitted one at a time, with no temporary collection.
pub struct SenmlEncoder<'a> {
    encoder: Encoder<Cursor<&'a mut [u8]>>,
    base_name: Path,
    prefix: &'a str,
    base_time: Option<f64>,
    remaining: u32,
    first: bool,
}

impl<'a> SenmlEncoder<'a> {
    /// Start a pack containing exactly `record_count` records.
    pub fn new(
        base_name: Path,
        base_time: Option<f64>,
        record_count: u32,
        out: &'a mut [u8],
    ) -> Result<Self, Error> {
        Self::new_prefixed(base_name, "", base_time, record_count, out)
    }

    /// Start a pack whose absolute names live below an Alternate Path.
    pub fn new_prefixed(
        base_name: Path,
        prefix: &'a str,
        base_time: Option<f64>,
        record_count: u32,
        out: &'a mut [u8],
    ) -> Result<Self, Error> {
        let mut encoder = Encoder::new(Cursor::new(out));
        encoder
            .array(record_count as u64)
            .map_err(|_| Error::BufferTooSmall)?;
        Ok(Self {
            encoder,
            base_name,
            prefix,
            base_time,
            remaining: record_count,
            first: true,
        })
    }

    /// Append one record.
    pub fn push(&mut self, record: SenmlRecord<'_>) -> Result<(), Error> {
        if self.remaining == 0 || !self.base_name.contains(&record.path) {
            return Err(Error::Malformed);
        }
        let has_name = record.path != self.base_name;
        let has_time = record.time.is_some();
        let mut fields = 1u64 + u64::from(has_name) + u64::from(has_time);
        if self.first {
            fields += 1 + u64::from(self.base_time.is_some());
        }
        self.encoder
            .map(fields)
            .map_err(|_| Error::BufferTooSmall)?;

        if self.first {
            let mut path_buf = [0u8; 88];
            let base = write_prefixed_path(self.prefix, self.base_name, true, &mut path_buf)?;
            self.encoder
                .i8(-2)
                .and_then(|e| e.str(base))
                .map_err(|_| Error::BufferTooSmall)?;
            if let Some(bt) = self.base_time {
                self.encoder
                    .i8(-3)
                    .and_then(|e| e.f64(bt))
                    .map_err(|_| Error::BufferTooSmall)?;
            }
        }
        if has_name {
            let mut path_buf = [0u8; 23];
            let relative = write_relative(self.base_name, record.path, &mut path_buf)?;
            self.encoder
                .u8(0)
                .and_then(|e| e.str(relative))
                .map_err(|_| Error::BufferTooSmall)?;
        }
        if let Some(time) = record.time {
            let relative = time - self.base_time.unwrap_or(0.0);
            self.encoder
                .u8(6)
                .and_then(|e| e.f64(relative))
                .map_err(|_| Error::BufferTooSmall)?;
        }
        encode_value(&mut self.encoder, record.value)?;
        self.first = false;
        self.remaining -= 1;
        Ok(())
    }

    /// Finish the pack and return its byte length.
    pub fn finish(self) -> Result<usize, Error> {
        if self.remaining == 0 {
            Ok(self.encoder.writer().position())
        } else {
            Err(Error::Malformed)
        }
    }
}

fn encode_value<W: minicbor::encode::Write>(
    enc: &mut Encoder<W>,
    value: ResourceValue<'_>,
) -> Result<(), Error> {
    let result = match value {
        ResourceValue::Bool(v) => enc.u8(4).and_then(|e| e.bool(v)),
        ResourceValue::Int(v) | ResourceValue::Time(v) => enc.u8(2).and_then(|e| e.i64(v)),
        ResourceValue::Uint(v) => enc.u8(2).and_then(|e| e.u64(v)),
        ResourceValue::Float(v) => enc.u8(2).and_then(|e| e.f64(v)),
        ResourceValue::Str(v) | ResourceValue::CoreLink(v) => enc.u8(3).and_then(|e| e.str(v)),
        ResourceValue::Opaque(v) => enc.u8(8).and_then(|e| e.bytes(v)),
        ResourceValue::ObjLink { object, instance } => {
            let mut buf = [0u8; 11];
            let text = write_objlink(object, instance, &mut buf)?;
            enc.str("vlo").and_then(|e| e.str(text))
        }
    };
    result.map(|_| ()).map_err(|_| Error::BufferTooSmall)
}

/// One resolved selection from a SenML FETCH Pack (RFC 8790).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SenmlFetchRecord {
    /// Absolute LwM2M path after Base Name and Name resolution.
    pub path: Path,
}

/// Allocation-free decoder for `application/senml-etch+cbor` FETCH Packs.
///
/// Fetch Records deliberately have no value field. Keeping this decoder separate from
/// [`SenmlDecoder`] makes accepting a valueless ordinary SenML representation impossible.
pub struct SenmlFetchDecoder<'a> {
    decoder: Decoder<'a>,
    remaining: u64,
    base_name: Path,
    prefix: &'a str,
}

impl<'a> SenmlFetchDecoder<'a> {
    /// Begin decoding a definite-length, non-empty Fetch Pack.
    pub fn new(payload: &'a [u8]) -> Result<Self, Error> {
        Self::new_prefixed(payload, "")
    }

    /// Decode a Fetch Pack whose absolute names include an Alternate Path.
    pub fn new_prefixed(payload: &'a [u8], prefix: &'a str) -> Result<Self, Error> {
        let mut decoder = Decoder::new(payload);
        let remaining = decoder
            .array()
            .map_err(|_| Error::Malformed)?
            .ok_or(Error::Malformed)?;
        if remaining == 0 {
            return Err(Error::Malformed);
        }
        Ok(Self {
            decoder,
            remaining,
            base_name: Path::ROOT,
            prefix,
        })
    }

    /// Decode the next path selection.
    pub fn next_record(&mut self) -> Result<Option<SenmlFetchRecord>, Error> {
        if self.remaining == 0 {
            return Ok(None);
        }
        self.remaining -= 1;
        let fields = self
            .decoder
            .map()
            .map_err(|_| Error::Malformed)?
            .ok_or(Error::Malformed)?;
        let mut name = None;
        let mut has_base_name = false;

        for _ in 0..fields {
            let key = self.decoder.i64().map_err(|_| Error::Malformed)?;
            match key {
                -2 => {
                    let base = self.decoder.str().map_err(|_| Error::Malformed)?;
                    self.base_name = parse_base(base, self.prefix)?;
                    has_base_name = true;
                }
                0 => name = Some(self.decoder.str().map_err(|_| Error::Malformed)?),
                // RFC 8790 permits time/unit selectors too. The current model has no
                // historical-record identity, so silently ignoring those selectors would
                // return incorrect data.
                -4 | -3 | 1 | 6 => return Err(Error::UnsupportedFormat),
                // Value fields and every other extension are forbidden in Fetch Records.
                _ => return Err(Error::Malformed),
            }
        }
        if name.is_none() && !has_base_name {
            return Err(Error::Malformed);
        }
        Ok(Some(SenmlFetchRecord {
            path: resolve_name(self.base_name, name.unwrap_or(""), self.prefix)?,
        }))
    }

    /// Finish the pack, rejecting unread records or trailing bytes.
    pub fn finish(self) -> Result<(), Error> {
        if self.remaining == 0 && self.decoder.position() == self.decoder.input().len() {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }
}

/// Streaming, allocation-free decoder for a SenML CBOR pack.
pub struct SenmlDecoder<'a> {
    decoder: Decoder<'a>,
    remaining: u64,
    base_name: Path,
    base_time: Option<f64>,
    prefix: &'a str,
}

impl<'a> SenmlDecoder<'a> {
    /// Begin decoding a definite-length SenML array.
    pub fn new(payload: &'a [u8]) -> Result<Self, Error> {
        Self::new_prefixed(payload, "")
    }

    /// Decode a pack whose absolute names include an Alternate Path.
    pub fn new_prefixed(payload: &'a [u8], prefix: &'a str) -> Result<Self, Error> {
        let mut decoder = Decoder::new(payload);
        let remaining = decoder
            .array()
            .map_err(|_| Error::Malformed)?
            .ok_or(Error::Malformed)?;
        Ok(Self {
            decoder,
            remaining,
            base_name: Path::ROOT,
            base_time: None,
            prefix,
        })
    }

    /// Decode the next record, resolving Base Name and Base Time.
    pub fn next_record(&mut self) -> Result<Option<DecodedRecord<'a>>, Error> {
        if self.remaining == 0 {
            return Ok(None);
        }
        self.remaining -= 1;
        let fields = self
            .decoder
            .map()
            .map_err(|_| Error::Malformed)?
            .ok_or(Error::Malformed)?;
        let mut name = None;
        let mut time = None;
        let mut value = None;

        for _ in 0..fields {
            match self.decoder.datatype().map_err(|_| Error::Malformed)? {
                Type::String => {
                    let key = self.decoder.str().map_err(|_| Error::Malformed)?;
                    if key != "vlo" || value.is_some() {
                        return Err(Error::Malformed);
                    }
                    let text = self.decoder.str().map_err(|_| Error::Malformed)?;
                    let (object, instance) = parse_objlink(text)?;
                    value = Some(SenmlValue::ObjLink { object, instance });
                }
                _ => {
                    let key = self.decoder.i64().map_err(|_| Error::Malformed)?;
                    match key {
                        -2 => {
                            let base = self.decoder.str().map_err(|_| Error::Malformed)?;
                            self.base_name = parse_base(base, self.prefix)?;
                        }
                        -3 => self.base_time = Some(decode_number(&mut self.decoder)?),
                        0 => name = Some(self.decoder.str().map_err(|_| Error::Malformed)?),
                        2 if value.is_none() => {
                            value = Some(decode_numeric_value(&mut self.decoder)?)
                        }
                        3 if value.is_none() => {
                            value = Some(SenmlValue::String(
                                self.decoder.str().map_err(|_| Error::Malformed)?,
                            ))
                        }
                        4 if value.is_none() => {
                            value = Some(SenmlValue::Bool(
                                self.decoder.bool().map_err(|_| Error::Malformed)?,
                            ))
                        }
                        6 => time = Some(decode_number(&mut self.decoder)?),
                        8 if value.is_none() => {
                            value = Some(SenmlValue::Opaque(
                                self.decoder.bytes().map_err(|_| Error::Malformed)?,
                            ))
                        }
                        _ => return Err(Error::Malformed),
                    }
                }
            }
        }

        let path = resolve_name(self.base_name, name.unwrap_or(""), self.prefix)?;
        let time = match (self.base_time, time) {
            (None, None) => None,
            (base, relative) => Some(base.unwrap_or(0.0) + relative.unwrap_or(0.0)),
        };
        Ok(Some(DecodedRecord {
            path,
            time,
            value: value.ok_or(Error::Malformed)?,
        }))
    }

    /// Finish the pack, rejecting unread records or trailing bytes.
    pub fn finish(self) -> Result<(), Error> {
        if self.remaining == 0 && self.decoder.position() == self.decoder.input().len() {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }
}

fn decode_number(decoder: &mut Decoder<'_>) -> Result<f64, Error> {
    match decoder.datatype().map_err(|_| Error::Malformed)? {
        Type::U8 | Type::U16 | Type::U32 | Type::U64 => decoder
            .u64()
            .map(|v| v as f64)
            .map_err(|_| Error::Malformed),
        Type::I8 | Type::I16 | Type::I32 | Type::I64 | Type::Int => decoder
            .i64()
            .map(|v| v as f64)
            .map_err(|_| Error::Malformed),
        Type::F16 | Type::F32 | Type::F64 => decoder.f64().map_err(|_| Error::Malformed),
        _ => Err(Error::Malformed),
    }
}

fn decode_numeric_value<'a>(decoder: &mut Decoder<'a>) -> Result<SenmlValue<'a>, Error> {
    match decoder.datatype().map_err(|_| Error::Malformed)? {
        Type::U8 | Type::U16 | Type::U32 | Type::U64 => decoder
            .u64()
            .map(SenmlValue::Unsigned)
            .map_err(|_| Error::Malformed),
        Type::I8 | Type::I16 | Type::I32 | Type::I64 | Type::Int => decoder
            .i64()
            .map(SenmlValue::Signed)
            .map_err(|_| Error::Malformed),
        Type::F16 | Type::F32 | Type::F64 => decoder
            .f64()
            .map(SenmlValue::Float)
            .map_err(|_| Error::Malformed),
        _ => Err(Error::Malformed),
    }
}

fn parse_base(text: &str, prefix: &str) -> Result<Path, Error> {
    let text = strip_prefix(text, prefix)?;
    if text == "/" {
        Ok(Path::ROOT)
    } else {
        Path::parse(text.strip_suffix('/').unwrap_or(text))
    }
}

fn resolve_name(base: Path, name: &str, prefix: &str) -> Result<Path, Error> {
    if name.starts_with('/') {
        return Path::parse(strip_prefix(name, prefix)?);
    }
    let relative = Path::parse(name)?;
    let mut path = base;
    for id in relative.ids() {
        path = path.child(*id).map_err(|_| Error::Malformed)?;
    }
    Ok(path)
}

fn strip_prefix<'a>(text: &'a str, prefix: &str) -> Result<&'a str, Error> {
    if prefix.is_empty() {
        return Ok(text);
    }
    let rest = text.strip_prefix(prefix).ok_or(Error::Malformed)?;
    if rest.is_empty() {
        Ok("/")
    } else if rest.starts_with('/') {
        Ok(rest)
    } else {
        Err(Error::Malformed)
    }
}

fn parse_objlink(text: &str) -> Result<(u16, u16), Error> {
    let (object, instance) = text.split_once(':').ok_or(Error::Malformed)?;
    if object.is_empty()
        || instance.is_empty()
        || !object.bytes().all(|b| b.is_ascii_digit())
        || !instance.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(Error::Malformed);
    }
    Ok((
        object.parse().map_err(|_| Error::Malformed)?,
        instance.parse().map_err(|_| Error::Malformed)?,
    ))
}

fn write_prefixed_path<'a>(
    prefix: &str,
    path: Path,
    trailing: bool,
    out: &'a mut [u8],
) -> Result<&'a str, Error> {
    let mut used = 0usize;
    for byte in prefix.bytes() {
        push_byte(out, &mut used, byte)?;
    }
    if prefix.is_empty() || path.depth() > 0 || trailing {
        push_byte(out, &mut used, b'/')?;
    }
    for (index, id) in path.ids().iter().enumerate() {
        if index > 0 {
            push_byte(out, &mut used, b'/')?;
        }
        push_u16(out, &mut used, *id)?;
    }
    if trailing && path.depth() > 0 {
        push_byte(out, &mut used, b'/')?;
    }
    core::str::from_utf8(&out[..used]).map_err(|_| Error::Malformed)
}

fn write_relative(base: Path, path: Path, out: &mut [u8]) -> Result<&str, Error> {
    let mut used = 0usize;
    for (index, id) in path.ids()[base.depth()..].iter().enumerate() {
        if index > 0 {
            push_byte(out, &mut used, b'/')?;
        }
        push_u16(out, &mut used, *id)?;
    }
    core::str::from_utf8(&out[..used]).map_err(|_| Error::Malformed)
}

fn write_objlink(object: u16, instance: u16, out: &mut [u8]) -> Result<&str, Error> {
    let mut used = 0usize;
    push_u16(out, &mut used, object)?;
    push_byte(out, &mut used, b':')?;
    push_u16(out, &mut used, instance)?;
    core::str::from_utf8(&out[..used]).map_err(|_| Error::Malformed)
}

fn push_u16(out: &mut [u8], used: &mut usize, value: u16) -> Result<(), Error> {
    let mut divisor = 10_000u16;
    while divisor > 1 && value / divisor == 0 {
        divisor /= 10;
    }
    loop {
        push_byte(out, used, b'0' + ((value / divisor) % 10) as u8)?;
        if divisor == 1 {
            return Ok(());
        }
        divisor /= 10;
    }
}

fn push_byte(out: &mut [u8], used: &mut usize, byte: u8) -> Result<(), Error> {
    let slot = out.get_mut(*used).ok_or(Error::BufferTooSmall)?;
    *slot = byte;
    *used += 1;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(text: &str) -> Path {
        Path::parse(text).unwrap()
    }

    #[test]
    fn fetch_pack_resolves_absolute_and_inherited_names() {
        // [{-2:"/3/0/", 0:"0"}, {0:"6/1"}]
        let bytes = [
            0x82, 0xa2, 0x21, 0x65, b'/', b'3', b'/', b'0', b'/', 0x00, 0x61, b'0', 0xa1, 0x00,
            0x63, b'6', b'/', b'1',
        ];
        let mut decoder = SenmlFetchDecoder::new(&bytes).unwrap();
        assert_eq!(decoder.next_record().unwrap().unwrap().path, path("/3/0/0"));
        assert_eq!(
            decoder.next_record().unwrap().unwrap().path,
            path("/3/0/6/1")
        );
        assert_eq!(decoder.next_record().unwrap(), None);
        decoder.finish().unwrap();
    }

    #[test]
    fn fetch_pack_rejects_values_and_empty_packs() {
        assert_eq!(
            SenmlFetchDecoder::new(&[0x80]).err(),
            Some(Error::Malformed)
        );
        // [{0:"/3/0/0", 2:1}]
        let with_value = [
            0x81, 0xa2, 0x00, 0x66, b'/', b'3', b'/', b'0', b'/', b'0', 0x02, 0x01,
        ];
        let mut decoder = SenmlFetchDecoder::new(&with_value).unwrap();
        assert_eq!(decoder.next_record(), Err(Error::Malformed));
    }

    #[test]
    fn all_nine_lwm2m_data_types_round_trip() {
        let records = [
            SenmlRecord {
                path: path("/3/0/0"),
                time: Some(1_005.0),
                value: ResourceValue::Str("slim2m"),
            },
            SenmlRecord {
                path: path("/3/0/1"),
                time: None,
                value: ResourceValue::Int(-750),
            },
            SenmlRecord {
                path: path("/3/0/2"),
                time: None,
                value: ResourceValue::Uint(u64::MAX),
            },
            SenmlRecord {
                path: path("/3/0/3"),
                time: None,
                value: ResourceValue::Float(22.4),
            },
            SenmlRecord {
                path: path("/3/0/4"),
                time: None,
                value: ResourceValue::Bool(true),
            },
            SenmlRecord {
                path: path("/3/0/5"),
                time: None,
                value: ResourceValue::Opaque(b"\x00\xff"),
            },
            SenmlRecord {
                path: path("/3/0/6"),
                time: None,
                value: ResourceValue::Time(1_476_186_613),
            },
            SenmlRecord {
                path: path("/3/0/7"),
                time: None,
                value: ResourceValue::ObjLink {
                    object: 66,
                    instance: 1,
                },
            },
            SenmlRecord {
                path: path("/3/0/8"),
                time: None,
                value: ResourceValue::CoreLink("</3/0/9>;gt=23"),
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
        let mut out = [0u8; 512];
        let len = encode(path("/3/0"), Some(1_000.0), &records, &mut out).unwrap();
        let mut decoder = SenmlDecoder::new(&out[..len]).unwrap();
        for (expected, ty) in records.iter().zip(types) {
            let decoded = decoder.next_record().unwrap().unwrap();
            assert_eq!(decoded.path, expected.path);
            assert_eq!(decoded.value_as(ty).unwrap(), expected.value);
        }
        assert_eq!(decoder.next_record().unwrap(), None);
        decoder.finish().unwrap();
    }

    #[test]
    fn base_name_and_base_time_are_resolved_for_following_records() {
        // [{-2:"/72/", -3:25462634, 0:"1/2", 2:22.4, 6:-5},
        //  {0:"1/2", 2:22.9, 6:-30}]
        let bytes = [
            0x82, 0xa5, 0x21, 0x64, b'/', b'7', b'2', b'/', 0x22, 0x1a, 0x01, 0x84, 0x87, 0x6a,
            0x00, 0x63, b'1', b'/', b'2', 0x02, 0xfb, 0x40, 0x36, 0x66, 0x66, 0x66, 0x66, 0x66,
            0x66, 0x06, 0x24, 0xa3, 0x00, 0x63, b'1', b'/', b'2', 0x02, 0xfb, 0x40, 0x36, 0xe6,
            0x66, 0x66, 0x66, 0x66, 0x66, 0x06, 0x38, 0x1d,
        ];
        let mut decoder = SenmlDecoder::new(&bytes).unwrap();
        let first = decoder.next_record().unwrap().unwrap();
        assert_eq!(first.path, path("/72/1/2"));
        assert_eq!(first.time, Some(25_462_629.0));
        let second = decoder.next_record().unwrap().unwrap();
        assert_eq!(second.path, path("/72/1/2"));
        assert_eq!(second.time, Some(25_462_604.0));
        decoder.finish().unwrap();
    }

    #[test]
    fn alternate_path_is_emitted_and_removed_during_decode() {
        let record = [SenmlRecord {
            path: path("/3/0/0"),
            time: None,
            value: ResourceValue::Str("slim2m"),
        }];
        let mut bytes = [0u8; 96];
        let mut encoder =
            SenmlEncoder::new_prefixed(path("/3/0"), "/lwm2m", None, 1, &mut bytes).unwrap();
        encoder.push(record[0]).unwrap();
        let len = encoder.finish().unwrap();

        let mut raw = Decoder::new(&bytes[..len]);
        assert_eq!(raw.array().unwrap(), Some(1));
        assert_eq!(raw.map().unwrap(), Some(3));
        assert_eq!(raw.i8().unwrap(), -2);
        assert_eq!(raw.str().unwrap(), "/lwm2m/3/0/");

        let mut decoder = SenmlDecoder::new_prefixed(&bytes[..len], "/lwm2m").unwrap();
        assert_eq!(decoder.next_record().unwrap().unwrap().path, path("/3/0/0"));
        decoder.finish().unwrap();
        assert!(SenmlDecoder::new(&bytes[..len])
            .unwrap()
            .next_record()
            .is_err());
    }

    #[test]
    fn the_specs_device_object_example_decodes() {
        let hex = "\
            90a321652f332f302f00613003744f70656e204d6f62696c6520416c6c69616e6365\
            a200613103764c69676874776569676874204d324d20436c69656e74\
            a20061320369333435303030313233a20061330363312e30\
            a20063362f300201a20063362f310205a20063372f3002190ed8\
            a20063372f3102191388a20063382f3002187da20063382f3102190384\
            a2006139021864a200623130020fa2006431312f300200\
            a200623133021a5182428fa20062313403662b30323a3030a200623136036155";
        let mut payload = [0u8; 256];
        let len = decode_hex(hex, &mut payload);
        let mut decoder = SenmlDecoder::new(&payload[..len]).unwrap();
        let first = decoder.next_record().unwrap().unwrap();
        assert_eq!(first.path, path("/3/0/0"));
        assert_eq!(
            first.value_as(DataType::String).unwrap(),
            ResourceValue::Str("Open Mobile Alliance")
        );
        let mut count = 1;
        let mut current_time = None;
        while let Some(record) = decoder.next_record().unwrap() {
            count += 1;
            if record.path == path("/3/0/13") {
                current_time = Some(record.value_as(DataType::Time).unwrap());
            }
        }
        assert_eq!(count, 16);
        assert_eq!(current_time, Some(ResourceValue::Time(1_367_491_215)));
        decoder.finish().unwrap();
    }

    #[test]
    fn truncated_and_malformed_payloads_are_errors_never_panics() {
        let record = [SenmlRecord {
            path: path("/3/0/0"),
            time: None,
            value: ResourceValue::Str("slim2m"),
        }];
        let mut bytes = [0u8; 64];
        let len = encode(path("/3/0"), None, &record, &mut bytes).unwrap();
        for end in 0..len {
            let result = SenmlDecoder::new(&bytes[..end]).and_then(|mut decoder| {
                while decoder.next_record()?.is_some() {}
                decoder.finish()
            });
            assert_eq!(
                result,
                Err(Error::Malformed),
                "accepted prefix length {end}"
            );
        }

        // A record with an unknown key cannot be skipped safely without allocation in
        // minicbor 2.3, so rejecting it is preferable to accepting a partial meaning.
        let malformed = [0x81, 0xa1, 0x18, 0x63, 0x00];
        let mut decoder = SenmlDecoder::new(&malformed).unwrap();
        assert_eq!(decoder.next_record(), Err(Error::Malformed));
    }

    #[test]
    fn a_short_output_buffer_is_reported() {
        let records = [SenmlRecord {
            path: path("/3/0/0"),
            time: None,
            value: ResourceValue::Str("Open Mobile Alliance"),
        }];
        assert_eq!(
            encode(path("/3/0"), None, &records, &mut [0u8; 4]),
            Err(Error::BufferTooSmall)
        );
    }

    fn decode_hex(text: &str, out: &mut [u8]) -> usize {
        let mut high = None;
        let mut used = 0;
        for byte in text.bytes().filter(|b| !b.is_ascii_whitespace()) {
            match high.take() {
                None => high = Some(nibble(byte)),
                Some(high) => {
                    out[used] = (high << 4) | nibble(byte);
                    used += 1;
                }
            }
        }
        assert!(high.is_none());
        used
    }

    fn nibble(byte: u8) -> u8 {
        match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            _ => panic!("bad hex"),
        }
    }
}
