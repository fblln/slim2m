//! CBOR content-format 60 for singular Resource values (Core §7.5.3).

use minicbor::data::Type;
use minicbor::decode::Decoder;
use minicbor::encode::write::Cursor;
use minicbor::Encoder;

use crate::model::{DataType, ResourceValue};
use crate::Error;

/// Encode one LwM2M Resource value as a CBOR data item.
pub fn encode(value: ResourceValue<'_>, out: &mut [u8]) -> Result<usize, Error> {
    let mut encoder = Encoder::new(Cursor::new(out));
    let result = match value {
        ResourceValue::Bool(value) => encoder.bool(value),
        ResourceValue::Int(value) | ResourceValue::Time(value) => encoder.i64(value),
        ResourceValue::Uint(value) => encoder.u64(value),
        ResourceValue::Float(value) => encoder.f64(value),
        ResourceValue::Str(value) | ResourceValue::CoreLink(value) => encoder.str(value),
        ResourceValue::Opaque(value) => encoder.bytes(value),
        ResourceValue::ObjLink { object, instance } => {
            let mut text = [0u8; 11];
            let len = write_objlink(object, instance, &mut text)?;
            encoder.str(core::str::from_utf8(&text[..len]).map_err(|_| Error::Malformed)?)
        }
    };
    result
        .map_err(|_| Error::BufferTooSmall)
        .map(|encoder| encoder.writer().position())
}

/// Decode one CBOR data item according to the Resource definition.
pub fn decode(payload: &[u8], ty: DataType) -> Result<ResourceValue<'_>, Error> {
    let mut decoder = Decoder::new(payload);
    let value = match ty {
        DataType::Boolean => ResourceValue::Bool(decoder.bool().map_err(|_| Error::Malformed)?),
        DataType::Integer => ResourceValue::Int(decode_i64(&mut decoder)?),
        DataType::Unsigned => ResourceValue::Uint(decoder.u64().map_err(|_| Error::Malformed)?),
        DataType::Float => ResourceValue::Float(decode_f64(&mut decoder)?),
        DataType::String => ResourceValue::Str(decoder.str().map_err(|_| Error::Malformed)?),
        DataType::Opaque => ResourceValue::Opaque(decoder.bytes().map_err(|_| Error::Malformed)?),
        DataType::Time => ResourceValue::Time(decode_i64(&mut decoder)?),
        DataType::ObjLink => {
            let text = decoder.str().map_err(|_| Error::Malformed)?;
            let (object, instance) = parse_objlink(text)?;
            ResourceValue::ObjLink { object, instance }
        }
        DataType::CoreLink => ResourceValue::CoreLink(decoder.str().map_err(|_| Error::Malformed)?),
        DataType::None => return Err(Error::TypeMismatch),
    };
    if decoder.position() != payload.len() {
        return Err(Error::Malformed);
    }
    Ok(value)
}

fn decode_i64(decoder: &mut Decoder<'_>) -> Result<i64, Error> {
    match decoder.datatype().map_err(|_| Error::Malformed)? {
        Type::U8 | Type::U16 | Type::U32 | Type::U64 => decoder
            .u64()
            .map_err(|_| Error::Malformed)?
            .try_into()
            .map_err(|_| Error::TypeMismatch),
        Type::I8 | Type::I16 | Type::I32 | Type::I64 | Type::Int => {
            decoder.i64().map_err(|_| Error::Malformed)
        }
        _ => Err(Error::TypeMismatch),
    }
}

fn decode_f64(decoder: &mut Decoder<'_>) -> Result<f64, Error> {
    match decoder.datatype().map_err(|_| Error::Malformed)? {
        Type::F16 | Type::F32 | Type::F64 => decoder.f64().map_err(|_| Error::Malformed),
        Type::U8 | Type::U16 | Type::U32 | Type::U64 => decoder
            .u64()
            .map(|value| value as f64)
            .map_err(|_| Error::Malformed),
        Type::I8 | Type::I16 | Type::I32 | Type::I64 | Type::Int => decoder
            .i64()
            .map(|value| value as f64)
            .map_err(|_| Error::Malformed),
        _ => Err(Error::TypeMismatch),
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

fn write_objlink(object: u16, instance: u16, out: &mut [u8; 11]) -> Result<usize, Error> {
    let mut used = write_u16(object, out, 0)?;
    out[used] = b':';
    used += 1;
    write_u16(instance, out, used)
}

fn write_u16(mut value: u16, out: &mut [u8; 11], start: usize) -> Result<usize, Error> {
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
    Ok(used)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_lwm2m_data_type_round_trips_as_one_cbor_item() {
        let values = [
            (ResourceValue::Bool(true), DataType::Boolean),
            (ResourceValue::Int(-7), DataType::Integer),
            (ResourceValue::Uint(u64::MAX), DataType::Unsigned),
            (ResourceValue::Float(22.5), DataType::Float),
            (ResourceValue::Str("sensor"), DataType::String),
            (ResourceValue::Opaque(b"\0\xff"), DataType::Opaque),
            (ResourceValue::Time(1_700_000_000), DataType::Time),
            (
                ResourceValue::ObjLink {
                    object: 66,
                    instance: 1,
                },
                DataType::ObjLink,
            ),
            (ResourceValue::CoreLink("</3/0>"), DataType::CoreLink),
        ];
        for (value, ty) in values {
            let mut out = [0u8; 64];
            let len = encode(value, &mut out).unwrap();
            assert_eq!(decode(&out[..len], ty).unwrap(), value);
        }
    }

    #[test]
    fn trailing_or_wrongly_typed_items_are_rejected() {
        assert_eq!(
            decode(&[0xf5, 0x00], DataType::Boolean),
            Err(Error::Malformed)
        );
        assert_eq!(decode(&[0xf5], DataType::Integer), Err(Error::TypeMismatch));
    }
}
