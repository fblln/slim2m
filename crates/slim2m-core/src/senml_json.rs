//! Allocation-free SenML JSON (`application/senml+json`, Core §7.5.6).
//!
//! Encoding streams directly into the caller's output buffer. Decoding borrows the
//! input and uses caller-owned scratch only for JSON string unescaping and Base64 data;
//! no syntax tree or hidden payload buffer is retained.

use crate::format::{decode_base64, write_base64};
use crate::link::Writer;
use crate::model::{DataType, ResourceValue};
use crate::{Error, Path};

/// One resolved record ready to encode as SenML JSON.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct JsonRecord<'a> {
    /// Absolute LwM2M path of the resource or resource instance.
    pub path: Path,
    /// Absolute representation time in seconds since the Unix epoch.
    pub time: Option<f64>,
    /// Resource value.
    pub value: ResourceValue<'a>,
}

/// A decoded JSON value before the object model supplies its LwM2M type.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum JsonValue<'a> {
    /// Non-negative integer carried by `v`.
    Unsigned(u64),
    /// Negative integer carried by `v`.
    Signed(i64),
    /// Floating-point numeric value carried by `v`.
    Float(f64),
    /// Boolean value carried by `vb`.
    Bool(bool),
    /// UTF-8 value carried by `vs`.
    String(&'a str),
    /// Decoded Base64 data carried by `vd`.
    Opaque(&'a [u8]),
    /// LwM2M's `vlo` Object Link extension.
    ObjLink {
        /// Target object ID.
        object: u16,
        /// Target instance ID.
        instance: u16,
    },
}

/// One decoded SenML JSON record with Base Name and Base Time resolved.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct JsonDecodedRecord<'a> {
    /// Absolute LwM2M path.
    pub path: Path,
    /// Absolute time.
    pub time: Option<f64>,
    /// Wire value.
    pub value: JsonValue<'a>,
}

impl<'a> JsonDecodedRecord<'a> {
    /// Interpret the wire value as the target resource's LwM2M type.
    pub fn value_as(self, ty: DataType) -> Result<ResourceValue<'a>, Error> {
        match (ty, self.value) {
            (DataType::String, JsonValue::String(v)) => Ok(ResourceValue::Str(v)),
            (DataType::CoreLink, JsonValue::String(v)) => Ok(ResourceValue::CoreLink(v)),
            (DataType::Integer, JsonValue::Signed(v)) => Ok(ResourceValue::Int(v)),
            (DataType::Integer, JsonValue::Unsigned(v)) if v <= i64::MAX as u64 => {
                Ok(ResourceValue::Int(v as i64))
            }
            (DataType::Unsigned, JsonValue::Unsigned(v)) => Ok(ResourceValue::Uint(v)),
            (DataType::Float, JsonValue::Float(v)) => Ok(ResourceValue::Float(v)),
            (DataType::Float, JsonValue::Signed(v)) => Ok(ResourceValue::Float(v as f64)),
            (DataType::Float, JsonValue::Unsigned(v)) => Ok(ResourceValue::Float(v as f64)),
            (DataType::Boolean, JsonValue::Bool(v)) => Ok(ResourceValue::Bool(v)),
            (DataType::Opaque, JsonValue::Opaque(v)) => Ok(ResourceValue::Opaque(v)),
            (DataType::Time, JsonValue::Signed(v)) => Ok(ResourceValue::Time(v)),
            (DataType::Time, JsonValue::Unsigned(v)) if v <= i64::MAX as u64 => {
                Ok(ResourceValue::Time(v as i64))
            }
            (DataType::ObjLink, JsonValue::ObjLink { object, instance }) => {
                Ok(ResourceValue::ObjLink { object, instance })
            }
            _ => Err(Error::TypeMismatch),
        }
    }
}

/// Encode a complete SenML JSON pack.
pub fn encode(
    base_name: Path,
    base_time: Option<f64>,
    records: &[JsonRecord<'_>],
    out: &mut [u8],
) -> Result<usize, Error> {
    let mut encoder = JsonEncoder::new(base_name, base_time, records.len(), out)?;
    for record in records {
        encoder.push(*record)?;
    }
    encoder.finish()
}

/// Streaming SenML JSON encoder over caller-owned output.
pub struct JsonEncoder<'a> {
    writer: Writer<'a>,
    base_name: Path,
    prefix: &'a str,
    base_time: Option<f64>,
    remaining: usize,
    first: bool,
}

impl<'a> JsonEncoder<'a> {
    /// Start a pack with exactly `record_count` records.
    pub fn new(
        base_name: Path,
        base_time: Option<f64>,
        record_count: usize,
        out: &'a mut [u8],
    ) -> Result<Self, Error> {
        Self::new_prefixed(base_name, "", base_time, record_count, out)
    }

    /// Start a pack below an Alternate Path.
    pub fn new_prefixed(
        base_name: Path,
        prefix: &'a str,
        base_time: Option<f64>,
        record_count: usize,
        out: &'a mut [u8],
    ) -> Result<Self, Error> {
        let mut writer = Writer::new(out);
        writer.push(b'[')?;
        Ok(Self {
            writer,
            base_name,
            prefix,
            base_time,
            remaining: record_count,
            first: true,
        })
    }

    /// Append one record.
    pub fn push(&mut self, record: JsonRecord<'_>) -> Result<(), Error> {
        if self.remaining == 0 || !self.base_name.contains(&record.path) {
            return Err(Error::Malformed);
        }
        if !self.first {
            self.writer.push(b',')?;
        }
        self.writer.push(b'{')?;
        let mut has_field = false;
        if self.first {
            field_name(&mut self.writer, &mut has_field, "bn")?;
            let mut path_buf = [0u8; 88];
            let base = write_prefixed_path(self.prefix, self.base_name, true, &mut path_buf)?;
            write_json_string(&mut self.writer, base)?;
            if let Some(base_time) = self.base_time {
                field_name(&mut self.writer, &mut has_field, "bt")?;
                write_f64(&mut self.writer, base_time)?;
            }
        }
        if record.path != self.base_name {
            field_name(&mut self.writer, &mut has_field, "n")?;
            let mut path_buf = [0u8; 23];
            let relative = write_relative(self.base_name, record.path, &mut path_buf)?;
            write_json_string(&mut self.writer, relative)?;
        }
        if let Some(time) = record.time {
            field_name(&mut self.writer, &mut has_field, "t")?;
            write_f64(&mut self.writer, time - self.base_time.unwrap_or(0.0))?;
        }
        encode_value(&mut self.writer, &mut has_field, record.value)?;
        self.writer.push(b'}')?;
        self.first = false;
        self.remaining -= 1;
        Ok(())
    }

    /// Finish the pack and return its encoded length.
    pub fn finish(mut self) -> Result<usize, Error> {
        if self.remaining != 0 {
            return Err(Error::Malformed);
        }
        self.writer.push(b']')?;
        Ok(self.writer.len())
    }
}

fn field_name(writer: &mut Writer<'_>, has_field: &mut bool, name: &str) -> Result<(), Error> {
    if *has_field {
        writer.push(b',')?;
    }
    write_json_string(writer, name)?;
    writer.push(b':')?;
    *has_field = true;
    Ok(())
}

fn encode_value(
    writer: &mut Writer<'_>,
    has_field: &mut bool,
    value: ResourceValue<'_>,
) -> Result<(), Error> {
    match value {
        ResourceValue::Bool(value) => {
            field_name(writer, has_field, "vb")?;
            writer.push_str(if value { "true" } else { "false" })
        }
        ResourceValue::Int(value) | ResourceValue::Time(value) => {
            field_name(writer, has_field, "v")?;
            write_i64(writer, value)
        }
        ResourceValue::Uint(value) => {
            field_name(writer, has_field, "v")?;
            writer.push_u64(value)
        }
        ResourceValue::Float(value) => {
            field_name(writer, has_field, "v")?;
            write_f64(writer, value)
        }
        ResourceValue::Str(value) | ResourceValue::CoreLink(value) => {
            field_name(writer, has_field, "vs")?;
            write_json_string(writer, value)
        }
        ResourceValue::Opaque(value) => {
            field_name(writer, has_field, "vd")?;
            writer.push(b'"')?;
            write_base64(value, writer)?;
            writer.push(b'"')
        }
        ResourceValue::ObjLink { object, instance } => {
            field_name(writer, has_field, "vlo")?;
            writer.push(b'"')?;
            writer.push_u64(object as u64)?;
            writer.push(b':')?;
            writer.push_u64(instance as u64)?;
            writer.push(b'"')
        }
    }
}

fn write_i64(writer: &mut Writer<'_>, value: i64) -> Result<(), Error> {
    if value < 0 {
        writer.push(b'-')?;
        writer.push_u64((value as i128).unsigned_abs() as u64)
    } else {
        writer.push_u64(value as u64)
    }
}

fn write_f64(writer: &mut Writer<'_>, value: f64) -> Result<(), Error> {
    if !value.is_finite() {
        return Err(Error::Malformed);
    }
    let mut buffer = ryu::Buffer::new();
    writer.push_str(buffer.format_finite(value))
}

fn write_json_string(writer: &mut Writer<'_>, value: &str) -> Result<(), Error> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    writer.push(b'"')?;
    for byte in value.bytes() {
        match byte {
            b'"' => writer.push_str("\\\"")?,
            b'\\' => writer.push_str("\\\\")?,
            0x08 => writer.push_str("\\b")?,
            0x0c => writer.push_str("\\f")?,
            b'\n' => writer.push_str("\\n")?,
            b'\r' => writer.push_str("\\r")?,
            b'\t' => writer.push_str("\\t")?,
            0x00..=0x1f => {
                writer.push_str("\\u00")?;
                writer.push(HEX[(byte >> 4) as usize])?;
                writer.push(HEX[(byte & 0x0f) as usize])?;
            }
            _ => writer.push(byte)?,
        }
    }
    writer.push(b'"')
}

/// Streaming SenML JSON decoder.
pub struct JsonDecoder<'a> {
    cursor: Cursor<'a>,
    base_name: Path,
    base_time: Option<f64>,
    prefix: &'a str,
    first: bool,
    ended: bool,
}

impl<'a> JsonDecoder<'a> {
    /// Begin decoding a SenML JSON pack.
    pub fn new(payload: &'a [u8]) -> Result<Self, Error> {
        Self::new_prefixed(payload, "")
    }

    /// Begin decoding a pack below an Alternate Path.
    pub fn new_prefixed(payload: &'a [u8], prefix: &'a str) -> Result<Self, Error> {
        let mut cursor = Cursor::new(payload);
        cursor.ws();
        cursor.expect(b'[')?;
        Ok(Self {
            cursor,
            base_name: Path::ROOT,
            base_time: None,
            prefix,
            first: true,
            ended: false,
        })
    }

    /// Decode the next record using caller-owned string/data scratch.
    pub fn next_record<'b>(
        &mut self,
        scratch_buf: &'b mut [u8],
    ) -> Result<Option<JsonDecodedRecord<'b>>, Error> {
        if self.ended {
            return Ok(None);
        }
        self.cursor.ws();
        if self.cursor.consume(b']') {
            self.ended = true;
            return Ok(None);
        }
        if !self.first {
            self.cursor.expect(b',')?;
            self.cursor.ws();
        }
        self.cursor.expect(b'{')?;
        self.first = false;

        let (path, time, value) = {
            let mut scratch = Scratch::new(scratch_buf);
            let mut name = None;
            let mut relative_time = None;
            let mut value = None;
            let mut fields = 0u16;
            let mut first_field = true;
            loop {
                self.cursor.ws();
                if self.cursor.consume(b'}') {
                    break;
                }
                if !first_field {
                    self.cursor.expect(b',')?;
                    self.cursor.ws();
                }
                first_field = false;
                let key = self.cursor.field()?;
                self.cursor.ws();
                self.cursor.expect(b':')?;
                self.cursor.ws();
                let bit = match key {
                    Field::BaseName => 1 << 0,
                    Field::BaseTime => 1 << 1,
                    Field::Name => 1 << 2,
                    Field::Time => 1 << 3,
                    Field::Value => 1 << 4,
                    Field::String => 1 << 5,
                    Field::Boolean => 1 << 6,
                    Field::Data => 1 << 7,
                    Field::ObjectLink => 1 << 8,
                    Field::Unknown => {
                        self.cursor.skip_value(0)?;
                        continue;
                    }
                };
                if fields & bit != 0 {
                    return Err(Error::Malformed);
                }
                fields |= bit;
                match key {
                    Field::BaseName => {
                        let range = self.cursor.string_into(&mut scratch)?;
                        let text = scratch.str(range)?;
                        self.base_name = parse_base(text, self.prefix)?;
                    }
                    Field::BaseTime => self.base_time = Some(self.cursor.number_f64()?),
                    Field::Name => name = Some(self.cursor.string_into(&mut scratch)?),
                    Field::Time => relative_time = Some(self.cursor.number_f64()?),
                    Field::Value => set_value(&mut value, self.cursor.numeric_value()?)?,
                    Field::String => {
                        let range = self.cursor.string_into(&mut scratch)?;
                        set_value(&mut value, PendingValue::String(range))?;
                    }
                    Field::Boolean => {
                        set_value(&mut value, PendingValue::Bool(self.cursor.boolean()?))?;
                    }
                    Field::Data => {
                        let encoded = self.cursor.string_into(&mut scratch)?;
                        let range = scratch.decode_base64_range(encoded)?;
                        set_value(&mut value, PendingValue::Opaque(range))?;
                    }
                    Field::ObjectLink => {
                        let range = self.cursor.string_into(&mut scratch)?;
                        let (object, instance) = parse_objlink(scratch.str(range.clone())?)?;
                        set_value(&mut value, PendingValue::ObjLink { object, instance })?;
                    }
                    // Unreachable: the bit match above consumes `Unknown` with `continue`.
                    // Refusing beats `unreachable!()` because this decoder runs on
                    // server-supplied bytes, where an impossible state should reject the
                    // payload rather than reset the device.
                    Field::Unknown => return Err(Error::Malformed),
                }
            }

            let name = match name {
                Some(range) => scratch.str(range)?,
                None => "",
            };
            let path = resolve_name(self.base_name, name, self.prefix)?;
            let time = match (self.base_time, relative_time) {
                (None, None) => None,
                (base, relative) => Some(base.unwrap_or(0.0) + relative.unwrap_or(0.0)),
            };
            let value = value.ok_or(Error::Malformed)?;
            (path, time, value)
        };
        let value = match value {
            PendingValue::Unsigned(v) => JsonValue::Unsigned(v),
            PendingValue::Signed(v) => JsonValue::Signed(v),
            PendingValue::Float(v) => JsonValue::Float(v),
            PendingValue::Bool(v) => JsonValue::Bool(v),
            PendingValue::String(range) => JsonValue::String(
                core::str::from_utf8(scratch_buf.get(range).ok_or(Error::Malformed)?)
                    .map_err(|_| Error::Malformed)?,
            ),
            PendingValue::Opaque(range) => {
                JsonValue::Opaque(scratch_buf.get(range).ok_or(Error::Malformed)?)
            }
            PendingValue::ObjLink { object, instance } => JsonValue::ObjLink { object, instance },
        };
        Ok(Some(JsonDecodedRecord { path, time, value }))
    }

    /// Finish the pack, rejecting unread records or trailing bytes.
    pub fn finish(mut self) -> Result<(), Error> {
        if !self.ended {
            self.cursor.ws();
            self.cursor.expect(b']')?;
        }
        self.cursor.ws();
        if self.cursor.pos == self.cursor.input.len() {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }
}

#[derive(Clone)]
enum PendingValue {
    Unsigned(u64),
    Signed(i64),
    Float(f64),
    Bool(bool),
    String(core::ops::Range<usize>),
    Opaque(core::ops::Range<usize>),
    ObjLink { object: u16, instance: u16 },
}

fn set_value(target: &mut Option<PendingValue>, value: PendingValue) -> Result<(), Error> {
    if target.replace(value).is_some() {
        Err(Error::Malformed)
    } else {
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum Field {
    BaseName,
    BaseTime,
    Name,
    Time,
    Value,
    String,
    Boolean,
    Data,
    ObjectLink,
    Unknown,
}

struct Cursor<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    const fn new(input: &'a [u8]) -> Self {
        Self { input, pos: 0 }
    }

    fn ws(&mut self) {
        while self
            .input
            .get(self.pos)
            .is_some_and(|byte| matches!(byte, b' ' | b'\n' | b'\r' | b'\t'))
        {
            self.pos += 1;
        }
    }

    fn expect(&mut self, byte: u8) -> Result<(), Error> {
        if self.consume(byte) {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }

    fn consume(&mut self, byte: u8) -> bool {
        if self.input.get(self.pos) == Some(&byte) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn field(&mut self) -> Result<Field, Error> {
        self.expect(b'"')?;
        let raw_start = self.pos;
        let mut decoded = [0u8; 4];
        let mut len = 0usize;
        let mut overflow = false;
        while let Some(byte) = self.input.get(self.pos).copied() {
            self.pos += 1;
            match byte {
                b'"' => {
                    core::str::from_utf8(&self.input[raw_start..self.pos - 1])
                        .map_err(|_| Error::Malformed)?;
                    if overflow {
                        return Ok(Field::Unknown);
                    }
                    return Ok(match &decoded[..len] {
                        b"bn" => Field::BaseName,
                        b"bt" => Field::BaseTime,
                        b"n" => Field::Name,
                        b"t" => Field::Time,
                        b"v" => Field::Value,
                        b"vs" => Field::String,
                        b"vb" => Field::Boolean,
                        b"vd" => Field::Data,
                        b"vlo" => Field::ObjectLink,
                        _ => Field::Unknown,
                    });
                }
                b'\\' => {
                    let mut escaped = [0u8; 4];
                    let escaped_len = self.escape_bytes(&mut escaped)?;
                    for value in &escaped[..escaped_len] {
                        if let Some(slot) = decoded.get_mut(len) {
                            *slot = *value;
                            len += 1;
                        } else {
                            overflow = true;
                        }
                    }
                }
                0x00..=0x1f => return Err(Error::Malformed),
                value => {
                    if let Some(slot) = decoded.get_mut(len) {
                        *slot = value;
                        len += 1;
                    } else {
                        overflow = true;
                    }
                }
            }
        }
        Err(Error::Malformed)
    }

    fn skip_value(&mut self, depth: u8) -> Result<(), Error> {
        if depth >= 8 {
            return Err(Error::CapacityExceeded);
        }
        self.ws();
        match self.input.get(self.pos).copied() {
            Some(b'"') => {
                self.field()?;
                Ok(())
            }
            Some(b'{') => {
                self.pos += 1;
                self.ws();
                if self.consume(b'}') {
                    return Ok(());
                }
                loop {
                    self.field()?;
                    self.ws();
                    self.expect(b':')?;
                    self.skip_value(depth + 1)?;
                    self.ws();
                    if self.consume(b'}') {
                        return Ok(());
                    }
                    self.expect(b',')?;
                    self.ws();
                }
            }
            Some(b'[') => {
                self.pos += 1;
                self.ws();
                if self.consume(b']') {
                    return Ok(());
                }
                loop {
                    self.skip_value(depth + 1)?;
                    self.ws();
                    if self.consume(b']') {
                        return Ok(());
                    }
                    self.expect(b',')?;
                    self.ws();
                }
            }
            Some(b't') | Some(b'f') => {
                self.boolean()?;
                Ok(())
            }
            Some(b'n') if self.input.get(self.pos..self.pos + 4) == Some(b"null") => {
                self.pos += 4;
                Ok(())
            }
            Some(b'-' | b'0'..=b'9') => {
                self.number_span()?;
                Ok(())
            }
            _ => Err(Error::Malformed),
        }
    }

    fn string_into(&mut self, scratch: &mut Scratch<'_>) -> Result<core::ops::Range<usize>, Error> {
        self.expect(b'"')?;
        let start = scratch.used;
        while let Some(byte) = self.input.get(self.pos).copied() {
            self.pos += 1;
            match byte {
                b'"' => {
                    core::str::from_utf8(&scratch.buf[start..scratch.used])
                        .map_err(|_| Error::Malformed)?;
                    return Ok(start..scratch.used);
                }
                b'\\' => self.escape_into(scratch)?,
                0x00..=0x1f => return Err(Error::Malformed),
                _ => scratch.push(byte)?,
            }
        }
        Err(Error::Malformed)
    }

    fn escape_into(&mut self, scratch: &mut Scratch<'_>) -> Result<(), Error> {
        let mut escaped = [0u8; 4];
        let len = self.escape_bytes(&mut escaped)?;
        for byte in &escaped[..len] {
            scratch.push(*byte)?;
        }
        Ok(())
    }

    fn escape_bytes(&mut self, out: &mut [u8; 4]) -> Result<usize, Error> {
        let escaped = *self.input.get(self.pos).ok_or(Error::Malformed)?;
        self.pos += 1;
        match escaped {
            b'"' | b'\\' | b'/' => {
                out[0] = escaped;
                Ok(1)
            }
            b'b' => {
                out[0] = 0x08;
                Ok(1)
            }
            b'f' => {
                out[0] = 0x0c;
                Ok(1)
            }
            b'n' => {
                out[0] = b'\n';
                Ok(1)
            }
            b'r' => {
                out[0] = b'\r';
                Ok(1)
            }
            b't' => {
                out[0] = b'\t';
                Ok(1)
            }
            b'u' => {
                let first = self.hex_quad()?;
                let scalar = if (0xd800..=0xdbff).contains(&first) {
                    if self.input.get(self.pos..self.pos + 2) != Some(b"\\u") {
                        return Err(Error::Malformed);
                    }
                    self.pos += 2;
                    let second = self.hex_quad()?;
                    if !(0xdc00..=0xdfff).contains(&second) {
                        return Err(Error::Malformed);
                    }
                    0x10000 + ((u32::from(first) - 0xd800) << 10) + (u32::from(second) - 0xdc00)
                } else if (0xdc00..=0xdfff).contains(&first) {
                    return Err(Error::Malformed);
                } else {
                    u32::from(first)
                };
                let character = char::from_u32(scalar).ok_or(Error::Malformed)?;
                let encoded = character.encode_utf8(out);
                Ok(encoded.len())
            }
            _ => Err(Error::Malformed),
        }
    }

    fn hex_quad(&mut self) -> Result<u16, Error> {
        let bytes = self
            .input
            .get(self.pos..self.pos + 4)
            .ok_or(Error::Malformed)?;
        self.pos += 4;
        let mut value = 0u16;
        for byte in bytes {
            let digit = u16::from(hex(*byte)?);
            value = value
                .checked_mul(16)
                .and_then(|value| value.checked_add(digit))
                .ok_or(Error::Malformed)?;
        }
        Ok(value)
    }

    fn boolean(&mut self) -> Result<bool, Error> {
        if self.input.get(self.pos..self.pos + 4) == Some(b"true") {
            self.pos += 4;
            Ok(true)
        } else if self.input.get(self.pos..self.pos + 5) == Some(b"false") {
            self.pos += 5;
            Ok(false)
        } else {
            Err(Error::Malformed)
        }
    }

    fn number_span(&mut self) -> Result<&'a str, Error> {
        let start = self.pos;
        self.consume(b'-');
        match self.input.get(self.pos).copied() {
            Some(b'0') => {
                self.pos += 1;
                if self.input.get(self.pos).is_some_and(u8::is_ascii_digit) {
                    return Err(Error::Malformed);
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while self.input.get(self.pos).is_some_and(u8::is_ascii_digit) {
                    self.pos += 1;
                }
            }
            _ => return Err(Error::Malformed),
        }
        if self.consume(b'.') {
            let fraction = self.pos;
            while self.input.get(self.pos).is_some_and(u8::is_ascii_digit) {
                self.pos += 1;
            }
            if self.pos == fraction {
                return Err(Error::Malformed);
            }
        }
        if self
            .input
            .get(self.pos)
            .is_some_and(|byte| matches!(byte, b'e' | b'E'))
        {
            self.pos += 1;
            if self
                .input
                .get(self.pos)
                .is_some_and(|byte| matches!(byte, b'+' | b'-'))
            {
                self.pos += 1;
            }
            let exponent = self.pos;
            while self.input.get(self.pos).is_some_and(u8::is_ascii_digit) {
                self.pos += 1;
            }
            if self.pos == exponent {
                return Err(Error::Malformed);
            }
        }
        core::str::from_utf8(&self.input[start..self.pos]).map_err(|_| Error::Malformed)
    }

    fn number_f64(&mut self) -> Result<f64, Error> {
        let value = self
            .number_span()?
            .parse::<f64>()
            .map_err(|_| Error::Malformed)?;
        if value.is_finite() {
            Ok(value)
        } else {
            Err(Error::Malformed)
        }
    }

    fn numeric_value(&mut self) -> Result<PendingValue, Error> {
        let text = self.number_span()?;
        if text.bytes().any(|byte| matches!(byte, b'.' | b'e' | b'E')) {
            let value = text.parse::<f64>().map_err(|_| Error::Malformed)?;
            return value
                .is_finite()
                .then_some(PendingValue::Float(value))
                .ok_or(Error::Malformed);
        }
        if text.starts_with('-') {
            text.parse::<i64>()
                .map(PendingValue::Signed)
                .map_err(|_| Error::Malformed)
        } else {
            text.parse::<u64>()
                .map(PendingValue::Unsigned)
                .map_err(|_| Error::Malformed)
        }
    }
}

struct Scratch<'a> {
    buf: &'a mut [u8],
    used: usize,
}

impl<'a> Scratch<'a> {
    const fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, used: 0 }
    }

    fn push(&mut self, byte: u8) -> Result<(), Error> {
        let slot = self.buf.get_mut(self.used).ok_or(Error::BufferTooSmall)?;
        *slot = byte;
        self.used += 1;
        Ok(())
    }

    fn str(&self, range: core::ops::Range<usize>) -> Result<&str, Error> {
        core::str::from_utf8(self.bytes(range)?).map_err(|_| Error::Malformed)
    }

    fn bytes(&self, range: core::ops::Range<usize>) -> Result<&[u8], Error> {
        self.buf.get(range).ok_or(Error::Malformed)
    }

    fn decode_base64_range(
        &mut self,
        encoded: core::ops::Range<usize>,
    ) -> Result<core::ops::Range<usize>, Error> {
        let start = self.used;
        if encoded.end > start {
            return Err(Error::Malformed);
        }
        let (head, tail) = self.buf.split_at_mut(start);
        let text = core::str::from_utf8(head.get(encoded).ok_or(Error::Malformed)?)
            .map_err(|_| Error::Malformed)?;
        let len = decode_base64(text, tail)?;
        self.used = self.used.checked_add(len).ok_or(Error::CapacityExceeded)?;
        Ok(start..self.used)
    }
}

fn hex(byte: u8) -> Result<u8, Error> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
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
        || !object.bytes().all(|byte| byte.is_ascii_digit())
        || !instance.bytes().all(|byte| byte.is_ascii_digit())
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
    let len = {
        let mut writer = Writer::new(out);
        writer.push_str(prefix)?;
        if prefix.is_empty() || path.depth() > 0 || trailing {
            writer.push(b'/')?;
        }
        for (index, id) in path.ids().iter().enumerate() {
            if index > 0 {
                writer.push(b'/')?;
            }
            writer.push_u64(*id as u64)?;
        }
        if trailing && path.depth() > 0 {
            writer.push(b'/')?;
        }
        writer.len()
    };
    core::str::from_utf8(&out[..len]).map_err(|_| Error::Malformed)
}

fn write_relative(base: Path, path: Path, out: &mut [u8]) -> Result<&str, Error> {
    let len = {
        let mut writer = Writer::new(out);
        for (index, id) in path.ids()[base.depth()..].iter().enumerate() {
            if index > 0 {
                writer.push(b'/')?;
            }
            writer.push_u64(*id as u64)?;
        }
        writer.len()
    };
    core::str::from_utf8(&out[..len]).map_err(|_| Error::Malformed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(text: &str) -> Path {
        Path::parse(text).unwrap()
    }

    #[test]
    fn all_nine_lwm2m_data_types_round_trip_without_allocation() {
        let records = [
            JsonRecord {
                path: path("/3/0/0"),
                time: Some(1_005.0),
                value: ResourceValue::Str("slim2m \"µ\""),
            },
            JsonRecord {
                path: path("/3/0/1"),
                time: None,
                value: ResourceValue::Int(i64::MIN),
            },
            JsonRecord {
                path: path("/3/0/2"),
                time: None,
                value: ResourceValue::Uint(u64::MAX),
            },
            JsonRecord {
                path: path("/3/0/3"),
                time: None,
                value: ResourceValue::Float(22.4),
            },
            JsonRecord {
                path: path("/3/0/4"),
                time: None,
                value: ResourceValue::Bool(true),
            },
            JsonRecord {
                path: path("/3/0/5"),
                time: None,
                value: ResourceValue::Opaque(b"\x00\xff"),
            },
            JsonRecord {
                path: path("/3/0/6"),
                time: None,
                value: ResourceValue::Time(1_476_186_613),
            },
            JsonRecord {
                path: path("/3/0/7"),
                time: None,
                value: ResourceValue::ObjLink {
                    object: 66,
                    instance: 1,
                },
            },
            JsonRecord {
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
        let mut encoded = [0u8; 768];
        let len = encode(path("/3/0"), Some(1_000.0), &records, &mut encoded).unwrap();
        let mut decoder = JsonDecoder::new(&encoded[..len]).unwrap();
        for (expected, ty) in records.iter().zip(types) {
            let mut scratch = [0u8; 96];
            let decoded = decoder.next_record(&mut scratch).unwrap().unwrap();
            assert_eq!(decoded.path, expected.path);
            assert_eq!(decoded.value_as(ty).unwrap(), expected.value);
        }
        assert_eq!(decoder.next_record(&mut []).unwrap(), None);
        decoder.finish().unwrap();
    }

    #[test]
    fn unicode_escapes_and_exponent_numbers_decode_strictly() {
        let payload = br#"[{"bn":"/3/0/","n":"0","vendor":{"x":[null,true,1,"ignored"]},"vs":"a\u00b5\ud83d\ude80"},
                           {"\u006e":"1","v":-1.25e2},
                           {"n":"2","vd":"\/w=="}]"#;
        let mut decoder = JsonDecoder::new(payload).unwrap();
        let mut text = [0u8; 32];
        let first = decoder.next_record(&mut text).unwrap().unwrap();
        assert_eq!(first.value, JsonValue::String("aµ🚀"));
        let mut numeric = [0u8; 8];
        let second = decoder.next_record(&mut numeric).unwrap().unwrap();
        assert_eq!(second.value, JsonValue::Float(-125.0));
        let mut opaque = [0u8; 8];
        let third = decoder.next_record(&mut opaque).unwrap().unwrap();
        assert_eq!(third.value, JsonValue::Opaque(b"\xff"));
        assert_eq!(decoder.next_record(&mut []).unwrap(), None);
        decoder.finish().unwrap();
    }

    #[test]
    fn malformed_json_duplicates_and_non_finite_values_are_rejected() {
        let mut decoder = JsonDecoder::new(br#"[{"n":"/3/0/0","v":1,"v":2}]"#).unwrap();
        assert_eq!(decoder.next_record(&mut [0u8; 16]), Err(Error::Malformed));
        assert_eq!(
            encode(
                Path::ROOT,
                None,
                &[JsonRecord {
                    path: path("/3/0/0"),
                    time: None,
                    value: ResourceValue::Float(f64::NAN),
                }],
                &mut [0u8; 64],
            ),
            Err(Error::Malformed)
        );
    }
}
