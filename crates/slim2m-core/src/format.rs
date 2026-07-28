//! Content formats: identifiers, negotiation, and the two the client must support.
//!
//! Core 1.2.2 §7.5 is explicit about the floor:
//!
//! > The LwM2M Client MUST support plain text, opaque, and CoRE Link data formats and it
//! > SHOULD support at least one of SenML CBOR, SenML JSON, or LwM2M CBOR data formats.
//!
//! CoRE Link lives in [`crate::link`]. Plain text and opaque are here. SenML CBOR lives
//! in [`crate::senml`] when the `cbor` feature is enabled.
//!
//! Plain text and opaque apply to **singular** resources and resource instances only
//! (§7.5.1, §7.5.2) — anything wider needs one of the structured formats.

use crate::{
    link::Writer,
    model::{DataType, ResourceValue},
    Error,
};

/// A CoAP Content-Format identifier.
///
/// Values from §7.5 tables 7.5.-1 through 7.5.-3.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum ContentFormat {
    /// `text/plain`, ID 0.
    PlainText,
    /// `application/link-format`, ID 40.
    LinkFormat,
    /// `application/octet-stream`, ID 42.
    Opaque,
    /// `application/cbor`, ID 60.
    Cbor,
    /// `application/senml+json`, ID 110.
    SenmlJson,
    /// `application/senml+cbor`, ID 112.
    SenmlCbor,
    /// `application/senml-etch+json`, ID 320. Added in 1.2.
    SenmlEtchJson,
    /// `application/senml-etch+cbor`, ID 322. Added in 1.2.
    SenmlEtchCbor,
    /// `application/vnd.oma.lwm2m+tlv`, ID 11542. Legacy; 1.1+ clients SHOULD NOT use it.
    Tlv,
    /// `application/vnd.oma.lwm2m+json`, ID 11543. Legacy; superseded by SenML JSON.
    LegacyJson,
    /// `application/vnd.oma.lwm2m+cbor`, ID 11544.
    Lwm2mCbor,
}

impl ContentFormat {
    /// The numeric Content-Format value carried in the CoAP option.
    pub fn id(self) -> u16 {
        match self {
            ContentFormat::PlainText => 0,
            ContentFormat::LinkFormat => 40,
            ContentFormat::Opaque => 42,
            ContentFormat::Cbor => 60,
            ContentFormat::SenmlJson => 110,
            ContentFormat::SenmlCbor => 112,
            ContentFormat::SenmlEtchJson => 320,
            ContentFormat::SenmlEtchCbor => 322,
            ContentFormat::Tlv => 11542,
            ContentFormat::LegacyJson => 11543,
            ContentFormat::Lwm2mCbor => 11544,
        }
    }

    /// Recognise a Content-Format value.
    ///
    /// `None` for anything not defined by LwM2M — which the caller answers with 4.15
    /// Unsupported Content-Format, not 4.00.
    pub fn from_id(id: u16) -> Option<ContentFormat> {
        Some(match id {
            0 => ContentFormat::PlainText,
            40 => ContentFormat::LinkFormat,
            42 => ContentFormat::Opaque,
            60 => ContentFormat::Cbor,
            110 => ContentFormat::SenmlJson,
            112 => ContentFormat::SenmlCbor,
            320 => ContentFormat::SenmlEtchJson,
            322 => ContentFormat::SenmlEtchCbor,
            11542 => ContentFormat::Tlv,
            11543 => ContentFormat::LegacyJson,
            11544 => ContentFormat::Lwm2mCbor,
            _ => return None,
        })
    }

    /// Whether this format can carry more than one value.
    ///
    /// Plain text and opaque cannot, so a Read spanning an instance or object must answer
    /// in a structured format regardless of what the server asked for.
    pub fn is_structured(self) -> bool {
        matches!(
            self,
            ContentFormat::SenmlJson
                | ContentFormat::SenmlCbor
                | ContentFormat::SenmlEtchJson
                | ContentFormat::SenmlEtchCbor
                | ContentFormat::Tlv
                | ContentFormat::LegacyJson
                | ContentFormat::Lwm2mCbor
        )
    }

    /// Whether this implementation currently supports the format.
    ///
    /// Kept honest deliberately: it tracks what is actually implemented, so negotiation
    /// cannot claim a format the encoder does not have.
    pub fn is_implemented(self) -> bool {
        match self {
            ContentFormat::PlainText
            | ContentFormat::Opaque
            | ContentFormat::LinkFormat
            | ContentFormat::Tlv => true,
            #[cfg(feature = "json")]
            ContentFormat::SenmlJson => true,
            #[cfg(feature = "cbor")]
            ContentFormat::Cbor | ContentFormat::SenmlCbor | ContentFormat::Lwm2mCbor => true,
            _ => false,
        }
    }
}

/// Choose the response format for a read-type operation.
///
/// §7.5: *"An LwM2M Server data request MAY contain an option specifying the data formats
/// the Server would prefer to receive […] if this data format is not accepted by the LwM2M
/// Client, the request is rejected; if the LwM2M Client doesn't support that option or if
/// the LwM2M Server expresses no data format preference, the LwM2M Client will use its own
/// preferred data format."*
///
/// So: an *unsupported explicit* preference is an error (4.15), while *no* preference falls
/// back to ours. `multiple_values` forces a structured format because plain text and opaque
/// can only carry one.
pub fn negotiate(
    preferred: Option<ContentFormat>,
    multiple_values: bool,
    fallback: ContentFormat,
) -> Result<ContentFormat, Error> {
    match preferred {
        Some(format) => {
            if !format.is_implemented() || (multiple_values && !format.is_structured()) {
                // [`Error::UnsupportedFormat`] rather than a generic refusal, because the
                // response code depends on it: 4.15 on a write, 4.06 on a read. See
                // [`crate::response::error_for`].
                return Err(Error::UnsupportedFormat);
            }
            Ok(format)
        }
        None => Ok(fallback),
    }
}

// ---- plain text -----------------------------------------------------------

/// Write a value in plain-text form (§7.5.1, representations from Appendix C).
///
/// Returns [`Error::NotAllowed`] for [`ResourceValue::Opaque`]: opaque values in plain text
/// are Base64, so use [`write_base64`] and set the format accordingly.
pub fn write_plain_text(value: &ResourceValue<'_>, w: &mut Writer<'_>) -> Result<(), Error> {
    match *value {
        // "Represented as the ASCII value 0 or 1."
        ResourceValue::Bool(b) => w.push(if b { b'1' } else { b'0' }),
        // Time uses "Same representation as Integer".
        ResourceValue::Int(v) | ResourceValue::Time(v) => write_i64(w, v),
        ResourceValue::Uint(v) => w.push_u64(v),
        ResourceValue::Float(v) => write_f64(w, v),
        ResourceValue::Str(s) | ResourceValue::CoreLink(s) => w.push_str(s),
        // "2 16-bit ASCII integers separated by a ':' ASCII character."
        ResourceValue::ObjLink { object, instance } => {
            w.push_u64(object as u64)?;
            w.push(b':')?;
            w.push_u64(instance as u64)
        }
        ResourceValue::Opaque(_) => Err(Error::NotAllowed),
    }
}

fn write_i64(w: &mut Writer<'_>, value: i64) -> Result<(), Error> {
    if value < 0 {
        w.push(b'-')?;
        // Negate via u64 so i64::MIN does not overflow.
        w.push_u64((value as i128).unsigned_abs() as u64)
    } else {
        w.push_u64(value as u64)
    }
}

/// Largest magnitude whose integer part this formatter handles.
const F64_INT_LIMIT: f64 = 9_223_372_036_854_775_000.0;

/// Fractional digits emitted before trailing zeros are trimmed.
///
/// The specification's own example renders 6.667e-11 as `"0.00000000006667"` — decimal
/// expansion, never exponent notation — so a fixed digit budget is required and 15 covers
/// the useful range of `f64` without exposing binary-representation noise.
const F64_FRAC_DIGITS: u32 = 15;

/// Write an `f64` in plain decimal, no exponent.
///
/// Deliberately hand-rolled. `core::fmt` would work on a host but costs 1.5–3 kB on
/// AVR-class targets, and `f64::abs`/`trunc`/`floor` are **not in `core`** — they need
/// `libm`. Integer casts truncate toward zero, which is all this needs.
///
/// Known limits, both documented rather than hidden:
///
/// - magnitudes at or above `i64::MAX` return [`Error::Unimplemented`];
/// - the result is not guaranteed to be the shortest round-tripping representation, which
///   would require a proper dtoa (Grisu/Ryū). For thresholds and sensor values this is
///   adequate; for exact float round-tripping it is not.
fn write_f64(w: &mut Writer<'_>, value: f64) -> Result<(), Error> {
    if !value.is_finite() {
        // Appendix C defines no representation for NaN or the infinities.
        return Err(Error::Malformed);
    }
    let negative = value < 0.0;
    let magnitude = if negative { -value } else { value };
    if magnitude >= F64_INT_LIMIT {
        return Err(Error::Unimplemented);
    }
    if negative {
        w.push(b'-')?;
    }

    let int_part = magnitude as u64; // truncates toward zero
    w.push_u64(int_part)?;

    let mut frac = magnitude - int_part as f64;
    if frac == 0.0 {
        return Ok(());
    }

    let mut digits = [0u8; F64_FRAC_DIGITS as usize];
    let mut used = 0usize;
    while used < digits.len() {
        frac *= 10.0;
        let digit = frac as u32; // 0..=9
        digits[used] = b'0' + digit as u8;
        used += 1;
        frac -= digit as f64;
        if frac == 0.0 {
            break;
        }
    }
    // Trim trailing zeros so 1.5 does not become 1.500000000000000.
    while used > 0 && digits[used - 1] == b'0' {
        used -= 1;
    }
    if used == 0 {
        return Ok(());
    }
    w.push(b'.')?;
    for d in &digits[..used] {
        w.push(*d)?;
    }
    Ok(())
}

/// Parse a plain-text payload into a value of the target type.
///
/// Borrowing types ([`DataType::String`], [`DataType::CoreLink`]) return a value borrowing
/// `text` directly, which is why this takes `&'a str` and returns `ResourceValue<'a>`.
/// [`DataType::Opaque`] is **not** handled here — it needs an output buffer, so use
/// [`decode_base64`].
pub fn parse_plain_text<'a>(text: &'a str, ty: DataType) -> Result<ResourceValue<'a>, Error> {
    match ty {
        DataType::String => Ok(ResourceValue::Str(text)),
        DataType::CoreLink => Ok(ResourceValue::CoreLink(text)),
        DataType::Boolean => match text {
            "0" => Ok(ResourceValue::Bool(false)),
            "1" => Ok(ResourceValue::Bool(true)),
            // Appendix C allows only 0 and 1 in plain text; "true"/"false" are the JSON
            // spelling and must not be accepted here.
            _ => Err(Error::Malformed),
        },
        DataType::Integer => parse_i64(text).map(ResourceValue::Int),
        DataType::Time => parse_i64(text).map(ResourceValue::Time),
        DataType::Unsigned => {
            require_digits(text)?;
            text.parse()
                .map(ResourceValue::Uint)
                .map_err(|_| Error::Malformed)
        }
        DataType::Float => {
            let body = text.strip_prefix('-').unwrap_or(text);
            let mut parts = body.split('.');
            let int = parts.next().unwrap_or("");
            let frac = parts.next();
            if parts.next().is_some() || int.is_empty() {
                return Err(Error::Malformed);
            }
            require_digits(int)?;
            if let Some(frac) = frac {
                require_digits(frac)?;
            }
            text.parse()
                .map(ResourceValue::Float)
                .map_err(|_| Error::Malformed)
        }
        DataType::ObjLink => {
            let (object, instance) = text.split_once(':').ok_or(Error::Malformed)?;
            require_digits(object)?;
            require_digits(instance)?;
            Ok(ResourceValue::ObjLink {
                object: object.parse().map_err(|_| Error::Malformed)?,
                instance: instance.parse().map_err(|_| Error::Malformed)?,
            })
        }
        DataType::Opaque => Err(Error::NotAllowed),
        DataType::None => Err(Error::NotAllowed),
    }
}

fn require_digits(s: &str) -> Result<(), Error> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::Malformed);
    }
    Ok(())
}

fn parse_i64(text: &str) -> Result<i64, Error> {
    let body = text.strip_prefix('-').unwrap_or(text);
    require_digits(body)?;
    text.parse().map_err(|_| Error::Malformed)
}

// ---- base64, for opaque values in plain text ------------------------------

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Base64-encode (RFC 4648, with padding), as Appendix C specifies for opaque values in
/// text form: `{0x01,0x02,0x03,0x04,0x05}` becomes `"AQIDBAU="`.
pub fn write_base64(data: &[u8], w: &mut Writer<'_>) -> Result<(), Error> {
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;

        w.push(B64[(triple >> 18) as usize & 0x3F])?;
        w.push(B64[(triple >> 12) as usize & 0x3F])?;
        if chunk.len() > 1 {
            w.push(B64[(triple >> 6) as usize & 0x3F])?;
        } else {
            w.push(b'=')?;
        }
        if chunk.len() > 2 {
            w.push(B64[triple as usize & 0x3F])?;
        } else {
            w.push(b'=')?;
        }
    }
    Ok(())
}

fn b64_value(byte: u8) -> Option<u32> {
    Some(match byte {
        b'A'..=b'Z' => (byte - b'A') as u32,
        b'a'..=b'z' => (byte - b'a') as u32 + 26,
        b'0'..=b'9' => (byte - b'0') as u32 + 52,
        b'+' => 62,
        b'/' => 63,
        _ => return None,
    })
}

/// Base64-decode into `out`, returning the number of bytes written.
///
/// Strict: rejects wrong length, misplaced padding and non-alphabet bytes rather than
/// skipping them, because this parses server-supplied input.
pub fn decode_base64(text: &str, out: &mut [u8]) -> Result<usize, Error> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err(Error::Malformed);
    }
    if bytes.is_empty() {
        return Ok(0);
    }
    let mut written = 0usize;
    for (i, quad) in bytes.chunks(4).enumerate() {
        let last = i == bytes.len() / 4 - 1;
        let pad = quad.iter().filter(|&&b| b == b'=').count();
        if pad > 2 || (pad > 0 && !last) {
            return Err(Error::Malformed);
        }
        // Padding must be a suffix: "A=B=" is invalid.
        if pad == 1 && quad[3] != b'=' {
            return Err(Error::Malformed);
        }
        if pad == 2 && (quad[2] != b'=' || quad[3] != b'=') {
            return Err(Error::Malformed);
        }

        let mut triple = 0u32;
        for &byte in quad.iter() {
            let value = if byte == b'=' {
                0
            } else {
                b64_value(byte).ok_or(Error::Malformed)?
            };
            triple = (triple << 6) | value;
        }

        let produced = 3 - pad;
        if written + produced > out.len() {
            return Err(Error::BufferTooSmall);
        }
        for shift in 0..produced {
            out[written] = (triple >> (16 - 8 * shift)) as u8;
            written += 1;
        }
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A rendered value, owned inline so tests can compare without `alloc`.
    struct Rendered {
        buf: [u8; 64],
        len: usize,
    }

    impl Rendered {
        fn as_str(&self) -> &str {
            core::str::from_utf8(&self.buf[..self.len]).unwrap()
        }
    }

    fn text_of(value: &ResourceValue<'_>) -> Rendered {
        let mut buf = [0u8; 64];
        let len = {
            let mut w = Writer::new(&mut buf);
            write_plain_text(value, &mut w).unwrap();
            w.len()
        };
        Rendered { buf, len }
    }

    #[test]
    fn content_format_ids_match_the_spec_tables() {
        for (format, id) in [
            (ContentFormat::PlainText, 0),
            (ContentFormat::LinkFormat, 40),
            (ContentFormat::Opaque, 42),
            (ContentFormat::Cbor, 60),
            (ContentFormat::SenmlJson, 110),
            (ContentFormat::SenmlCbor, 112),
            (ContentFormat::SenmlEtchJson, 320),
            (ContentFormat::SenmlEtchCbor, 322),
            (ContentFormat::Tlv, 11542),
            (ContentFormat::LegacyJson, 11543),
            (ContentFormat::Lwm2mCbor, 11544),
        ] {
            assert_eq!(format.id(), id);
            assert_eq!(ContentFormat::from_id(id), Some(format));
        }
        assert_eq!(
            ContentFormat::from_id(999),
            None,
            "unknown → 4.15, not a panic"
        );
    }

    #[test]
    fn negotiation_rejects_explicit_unsupported_but_falls_back_when_silent() {
        // No preference → our fallback.
        assert_eq!(
            negotiate(None, false, ContentFormat::PlainText),
            Ok(ContentFormat::PlainText)
        );
        // Explicit and supported → honoured.
        assert_eq!(
            negotiate(Some(ContentFormat::Opaque), false, ContentFormat::PlainText),
            Ok(ContentFormat::Opaque)
        );
        // Explicit but not implemented → rejected, and specifically as a *format* error so
        // the response code comes out as 4.15 or 4.06 rather than 4.05.
        assert_eq!(
            negotiate(
                Some(ContentFormat::LegacyJson),
                false,
                ContentFormat::PlainText
            ),
            Err(Error::UnsupportedFormat)
        );
        #[cfg(feature = "json")]
        assert_eq!(
            negotiate(
                Some(ContentFormat::SenmlJson),
                true,
                ContentFormat::PlainText
            ),
            Ok(ContentFormat::SenmlJson)
        );
        #[cfg(feature = "cbor")]
        assert_eq!(
            negotiate(
                Some(ContentFormat::SenmlCbor),
                true,
                ContentFormat::PlainText
            ),
            Ok(ContentFormat::SenmlCbor)
        );
        // Multiple values cannot go in plain text.
        assert_eq!(
            negotiate(
                Some(ContentFormat::PlainText),
                true,
                ContentFormat::PlainText
            ),
            Err(Error::UnsupportedFormat)
        );
        assert!(!ContentFormat::PlainText.is_structured());
        assert!(ContentFormat::SenmlCbor.is_structured());
    }

    #[test]
    fn booleans_are_zero_and_one() {
        assert_eq!(text_of(&ResourceValue::Bool(true)).as_str(), "1");
        assert_eq!(text_of(&ResourceValue::Bool(false)).as_str(), "0");
    }

    #[test]
    fn integers_including_extremes() {
        assert_eq!(text_of(&ResourceValue::Int(0)).as_str(), "0");
        assert_eq!(
            text_of(&ResourceValue::Int(-750)).as_str(),
            "-750",
            "spec example"
        );
        assert_eq!(
            text_of(&ResourceValue::Int(i64::MIN)).as_str(),
            "-9223372036854775808",
            "i64::MIN must not overflow on negation"
        );
        assert_eq!(
            text_of(&ResourceValue::Uint(18)).as_str(),
            "18",
            "spec example"
        );
    }

    #[test]
    fn time_is_an_ascii_integer() {
        assert_eq!(
            text_of(&ResourceValue::Time(1_476_186_613)).as_str(),
            "1476186613",
            "spec example"
        );
    }

    #[test]
    fn object_links_use_a_colon() {
        assert_eq!(
            text_of(&ResourceValue::ObjLink {
                object: 3,
                instance: 0
            })
            .as_str(),
            "3:0"
        );
        assert_eq!(
            text_of(&ResourceValue::ObjLink {
                object: 65535,
                instance: 65535
            })
            .as_str(),
            "65535:65535",
            "the null link"
        );
    }

    #[test]
    fn floats_use_decimal_expansion_never_exponent() {
        assert_eq!(text_of(&ResourceValue::Float(0.0)).as_str(), "0");
        assert_eq!(text_of(&ResourceValue::Float(1.5)).as_str(), "1.5");
        assert_eq!(text_of(&ResourceValue::Float(-1.25)).as_str(), "-1.25");
        assert_eq!(
            text_of(&ResourceValue::Float(42.0)).as_str(),
            "42",
            "no trailing .0"
        );

        // The spec's own example: 6.667e-11 must render expanded.
        let rendered = text_of(&ResourceValue::Float(6.667e-11));
        assert!(
            rendered.as_str().starts_with("0.0000000000666"),
            "expected decimal expansion, got {}",
            rendered.as_str()
        );
        assert!(
            !rendered.as_str().contains('e'),
            "exponent notation is not permitted"
        );
    }

    #[test]
    fn non_finite_and_huge_floats_are_refused_not_mangled() {
        let mut buf = [0u8; 64];
        let mut w = Writer::new(&mut buf);
        assert_eq!(
            write_plain_text(&ResourceValue::Float(f64::NAN), &mut w),
            Err(Error::Malformed)
        );
        assert_eq!(
            write_plain_text(&ResourceValue::Float(f64::INFINITY), &mut w),
            Err(Error::Malformed)
        );
        assert_eq!(
            write_plain_text(&ResourceValue::Float(1e30), &mut w),
            Err(Error::Unimplemented),
            "documented limit, not silent corruption"
        );
    }

    #[test]
    fn opaque_is_not_a_plain_text_value() {
        let mut buf = [0u8; 16];
        let mut w = Writer::new(&mut buf);
        assert_eq!(
            write_plain_text(&ResourceValue::Opaque(&[1, 2, 3]), &mut w),
            Err(Error::NotAllowed),
            "use write_base64 instead"
        );
    }

    #[test]
    fn parses_each_type() {
        assert_eq!(
            parse_plain_text("hello", DataType::String),
            Ok(ResourceValue::Str("hello"))
        );
        assert_eq!(
            parse_plain_text("1", DataType::Boolean),
            Ok(ResourceValue::Bool(true))
        );
        assert_eq!(
            parse_plain_text("0", DataType::Boolean),
            Ok(ResourceValue::Bool(false))
        );
        assert_eq!(
            parse_plain_text("-750", DataType::Integer),
            Ok(ResourceValue::Int(-750))
        );
        assert_eq!(
            parse_plain_text("18", DataType::Unsigned),
            Ok(ResourceValue::Uint(18))
        );
        assert_eq!(
            parse_plain_text("1476186613", DataType::Time),
            Ok(ResourceValue::Time(1_476_186_613))
        );
        assert_eq!(
            parse_plain_text("3:0", DataType::ObjLink),
            Ok(ResourceValue::ObjLink {
                object: 3,
                instance: 0
            })
        );
        assert_eq!(
            parse_plain_text("1.5", DataType::Float),
            Ok(ResourceValue::Float(1.5))
        );
    }

    #[test]
    fn rejects_json_spellings_and_junk() {
        // "true"/"false" are the JSON representation, not the plain-text one.
        assert_eq!(
            parse_plain_text("true", DataType::Boolean),
            Err(Error::Malformed)
        );
        assert_eq!(
            parse_plain_text("2", DataType::Boolean),
            Err(Error::Malformed)
        );
        assert_eq!(
            parse_plain_text("", DataType::Integer),
            Err(Error::Malformed)
        );
        assert_eq!(
            parse_plain_text("-1", DataType::Unsigned),
            Err(Error::Malformed)
        );
        assert_eq!(
            parse_plain_text("1e5", DataType::Float),
            Err(Error::Malformed)
        );
        assert_eq!(
            parse_plain_text("3", DataType::ObjLink),
            Err(Error::Malformed)
        );
        assert_eq!(
            parse_plain_text("3:x", DataType::ObjLink),
            Err(Error::Malformed)
        );
        assert_eq!(
            parse_plain_text("x", DataType::Opaque),
            Err(Error::NotAllowed)
        );
        assert_eq!(
            parse_plain_text("x", DataType::None),
            Err(Error::NotAllowed)
        );
    }

    #[test]
    fn base64_matches_the_specs_example() {
        let mut buf = [0u8; 32];
        let n = {
            let mut w = Writer::new(&mut buf);
            write_base64(&[0x01, 0x02, 0x03, 0x04, 0x05], &mut w).unwrap();
            w.len()
        };
        assert_eq!(core::str::from_utf8(&buf[..n]).unwrap(), "AQIDBAU=");
    }

    #[test]
    fn base64_round_trips_every_padding_case() {
        for data in [
            &[][..],
            &[0xFF][..],
            &[0xFF, 0x00][..],
            &[0xDE, 0xAD, 0xBE][..],
        ] {
            let mut encoded = [0u8; 32];
            let n = {
                let mut w = Writer::new(&mut encoded);
                write_base64(data, &mut w).unwrap();
                w.len()
            };
            let text = core::str::from_utf8(&encoded[..n]).unwrap();
            let mut decoded = [0u8; 32];
            let m = decode_base64(text, &mut decoded).unwrap();
            assert_eq!(&decoded[..m], data, "round trip failed for {text:?}");
        }
    }

    #[test]
    fn base64_decoding_is_strict() {
        let mut out = [0u8; 16];
        assert_eq!(decode_base64("AQID", &mut out), Ok(3));
        assert_eq!(
            decode_base64("AQI", &mut out),
            Err(Error::Malformed),
            "bad length"
        );
        assert_eq!(
            decode_base64("A=ID", &mut out),
            Err(Error::Malformed),
            "padding inside"
        );
        assert_eq!(
            decode_base64("AQ=D", &mut out),
            Err(Error::Malformed),
            "padding not a suffix"
        );
        assert_eq!(
            decode_base64("AQ!D", &mut out),
            Err(Error::Malformed),
            "not alphabet"
        );
        assert_eq!(
            decode_base64("AQIDBAU=", &mut [0u8; 2]),
            Err(Error::BufferTooSmall)
        );
    }
}
