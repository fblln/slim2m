//! CoAP message coding (RFC 7252 §3), no allocator and no dependencies.
//!
//! # Why this is in the core rather than the host crate
//!
//! `ARCHITECTURE.md` §2.2 planned to reuse `coap-lite` in `slim2m-hosted` and booked
//! "an MCU port must reimplement CoAP message coding" as debt to be paid at M12. Writing
//! it here instead pays less, not more:
//!
//! * The core has to *decide* on CoAP facts — which token a notification carries, whether
//!   Observe is set, which block is next. With the codec in the host crate those facts
//!   need a second, core-side representation plus a conversion layer, so the duplication
//!   arrives immediately rather than at M12.
//! * [`crate::response::Code`] is already a CoAP response code and already says it is
//!   "independent of whichever CoAP crate the host layer ends up using".
//! * `coap-lite` needs `alloc`. This does not, so the same code serves the Pi and the MCU.
//!
//! The cost is this file. It is the ~400 lines §2.2 estimated, and it deletes a dependency
//! rather than adding one.
//!
//! # Shape
//!
//! Decoding borrows: a [`Message`] points into the receive buffer and copies nothing, and
//! options are delta-decoded lazily by [`Options`] because most messages are inspected for
//! one or two options and never fully walked.
//!
//! Encoding writes into a caller-supplied buffer through [`Encoder`], which enforces the
//! one rule delta coding imposes: **options must be added in ascending order**.

use crate::link::Writer;
use crate::response::Code;
use crate::{Error, Path};

/// Maximum CoAP token length in bytes (RFC 7252 §3).
pub const MAX_TOKEN_LEN: usize = 8;

/// The four-byte fixed header, before the token.
const HEADER_LEN: usize = 4;

/// Separates the options from the payload (RFC 7252 §3).
const PAYLOAD_MARKER: u8 = 0xFF;

/// Message type (RFC 7252 §4).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Type {
    /// Confirmable: retransmitted until acknowledged.
    Con,
    /// Non-confirmable: sent once, never retransmitted.
    Non,
    /// Acknowledgement, possibly piggybacking a response.
    Ack,
    /// Reset: the message could not be processed. Cancels an observation when sent in
    /// reply to a notification (RFC 7641 §3.6).
    Rst,
}

impl Type {
    const fn from_bits(bits: u8) -> Type {
        match bits {
            0 => Type::Con,
            1 => Type::Non,
            2 => Type::Ack,
            _ => Type::Rst,
        }
    }

    const fn bits(self) -> u8 {
        match self {
            Type::Con => 0,
            Type::Non => 1,
            Type::Ack => 2,
            Type::Rst => 3,
        }
    }
}

/// Request method codes (RFC 7252 §12.1.1), plus the two LwM2M 1.1 needs.
///
/// FETCH and iPATCH (RFC 8132) carry the composite operations: Read-Composite is FETCH,
/// Write-Composite is iPATCH.
pub mod method {
    /// GET — Read, Discover, Observe.
    pub const GET: u8 = 1;
    /// POST — Execute, Create, Update, partial Write.
    pub const POST: u8 = 2;
    /// PUT — Write (replace), Write-Attributes.
    pub const PUT: u8 = 3;
    /// DELETE — Delete, De-register.
    pub const DELETE: u8 = 4;
    /// FETCH (RFC 8132) — Read-Composite.
    pub const FETCH: u8 = 5;
    /// PATCH (RFC 8132).
    pub const PATCH: u8 = 6;
    /// iPATCH (RFC 8132) — Write-Composite.
    pub const IPATCH: u8 = 7;
}

/// CoAP option numbers (RFC 7252 §12.2, RFC 7641, RFC 7959).
///
/// Only the ones LwM2M uses. An option number's low bit decides whether it is critical:
/// odd is critical, even is elective (RFC 7252 §5.4.1).
pub mod option {
    /// ETag (4).
    pub const ETAG: u16 = 4;
    /// Observe (6) — RFC 7641.
    pub const OBSERVE: u16 = 6;
    /// Location-Path (8) — carries the registration location in a 2.01.
    pub const LOCATION_PATH: u16 = 8;
    /// Uri-Path (11).
    pub const URI_PATH: u16 = 11;
    /// Content-Format (12).
    pub const CONTENT_FORMAT: u16 = 12;
    /// Max-Age (14).
    pub const MAX_AGE: u16 = 14;
    /// Uri-Query (15).
    pub const URI_QUERY: u16 = 15;
    /// Accept (17).
    pub const ACCEPT: u16 = 17;
    /// Location-Query (20).
    pub const LOCATION_QUERY: u16 = 20;
    /// Block2 (23) — RFC 7959, blockwise response.
    pub const BLOCK2: u16 = 23;
    /// Block1 (27) — RFC 7959, blockwise request.
    pub const BLOCK1: u16 = 27;
    /// Size2 (28) — RFC 7959.
    pub const SIZE2: u16 = 28;
    /// Size1 (60) — RFC 7959.
    pub const SIZE1: u16 = 60;
    /// Echo (252) — RFC 9175 freshness challenge.
    pub const ECHO: u16 = 252;

    /// Whether an option must be understood or the message rejected (RFC 7252 §5.4.1).
    pub const fn is_critical(number: u16) -> bool {
        number & 1 == 1
    }
}

/// A decoded CoAP message borrowing the buffer it was decoded from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Message<'a> {
    /// Message type.
    pub ty: Type,
    /// Code byte: a method for a request, a [`Code`] for a response, 0 for empty.
    pub code: u8,
    /// Message ID, for acknowledgement matching and deduplication.
    pub id: u16,
    /// Token, for request/response matching. At most [`MAX_TOKEN_LEN`] bytes.
    pub token: &'a [u8],
    /// The raw option region, still delta-coded. Walk it with [`Message::options`].
    options: &'a [u8],
    /// Payload, empty if there was no payload marker.
    pub payload: &'a [u8],
}

impl<'a> Message<'a> {
    /// Decode one datagram.
    ///
    /// Returns [`Error::Malformed`] for anything RFC 7252 §3 forbids: a version other
    /// than 1, a token longer than 8 bytes, a truncated header or token, an option
    /// running past the end, a payload marker with no payload, or a non-empty
    /// message with code 0.
    ///
    /// Options are *not* walked here. Their structure is validated, because the payload
    /// cannot be located without walking them, but their values are not interpreted.
    pub fn decode(bytes: &'a [u8]) -> Result<Message<'a>, Error> {
        if bytes.len() < HEADER_LEN {
            return Err(Error::Malformed);
        }
        if bytes[0] >> 6 != 1 {
            return Err(Error::Malformed); // version must be 1
        }
        let ty = Type::from_bits((bytes[0] >> 4) & 0x03);
        let tkl = (bytes[0] & 0x0F) as usize;
        if tkl > MAX_TOKEN_LEN {
            return Err(Error::Malformed); // 9..15 are reserved
        }
        let code = bytes[1];
        let id = u16::from_be_bytes([bytes[2], bytes[3]]);

        let rest = bytes.get(HEADER_LEN..).ok_or(Error::Malformed)?;
        let token = rest.get(..tkl).ok_or(Error::Malformed)?;
        let after_token = &rest[tkl..];

        // An empty message (code 0) is a bare ACK or RST and MUST carry nothing else.
        if code == 0 && (tkl != 0 || !after_token.is_empty()) {
            return Err(Error::Malformed);
        }

        let split = option_region_len(after_token)?;
        let options = &after_token[..split];
        let payload = match after_token.get(split) {
            None => &after_token[after_token.len()..],
            Some(&PAYLOAD_MARKER) => {
                let payload = &after_token[split + 1..];
                if payload.is_empty() {
                    // "The presence of a marker followed by a zero-length payload MUST be
                    // processed as a message format error." — RFC 7252 §3.
                    return Err(Error::Malformed);
                }
                payload
            }
            Some(_) => return Err(Error::Malformed),
        };

        Ok(Message {
            ty,
            code,
            id,
            token,
            options,
            payload,
        })
    }

    /// Iterate the options in ascending number order, as `(number, value)`.
    pub fn options(&self) -> Options<'a> {
        Options {
            rest: self.options,
            number: 0,
        }
    }

    /// Borrow the same message metadata with a replacement payload.
    ///
    /// Used after a caller-owned Block1 buffer has assembled the complete request body;
    /// options and token continue to borrow the original datagram.
    pub(crate) fn with_payload<'b>(&self, payload: &'b [u8]) -> Message<'b>
    where
        'a: 'b,
    {
        Message {
            ty: self.ty,
            code: self.code,
            id: self.id,
            token: self.token,
            options: self.options,
            payload,
        }
    }

    /// The value of the first occurrence of an option, if present.
    pub fn option(&self, number: u16) -> Option<&'a [u8]> {
        self.options()
            .flatten()
            .find(|(n, _)| *n == number)
            .map(|(_, v)| v)
    }

    /// An option's value decoded as an unsigned integer (RFC 7252 §3.2).
    ///
    /// `None` if absent; `Some(0)` for a zero-length value, which is how CoAP writes zero.
    pub fn option_uint(&self, number: u16) -> Option<u32> {
        self.option(number).and_then(decode_uint)
    }

    /// The code as a response [`Code`]. Meaningless for a request; check [`Message::is_response`].
    pub fn response_code(&self) -> Code {
        Code::from_u8(self.code)
    }

    /// Whether the code is a request method (class 0, non-zero).
    pub fn is_request(&self) -> bool {
        self.code != 0 && self.code >> 5 == 0
    }

    /// Whether the code is a response (class 2, 4 or 5).
    pub fn is_response(&self) -> bool {
        self.code >> 5 >= 2
    }

    /// Whether this is an empty message: a bare ACK or RST.
    pub fn is_empty(&self) -> bool {
        self.code == 0
    }

    /// Reconstruct the request path from the Uri-Path options.
    ///
    /// Registration URIs (`/rd`, `/rd/{location}`) and the Send endpoint (`/dp`) are not
    /// numeric, so this returns [`Error::Malformed`] for them — use [`Message::options`]
    /// and match the segments directly.
    pub fn uri_path(&self) -> Result<Path, Error> {
        let mut path = Path::ROOT;
        for option in self.options() {
            let (number, value) = option?;
            if number != option::URI_PATH {
                continue;
            }
            let segment = core::str::from_utf8(value).map_err(|_| Error::Malformed)?;
            if segment.is_empty() || !segment.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Error::Malformed);
            }
            let id: u16 = segment.parse().map_err(|_| Error::Malformed)?;
            path = path.child(id)?;
        }
        Ok(path)
    }

    /// Whether any critical option is not in `understood`.
    ///
    /// RFC 7252 §5.4.1: a request carrying an unrecognised critical option must be
    /// answered 4.02 Bad Option, and an unrecognised critical option in a response makes
    /// the response unusable. Elective options are ignored instead.
    pub fn unknown_critical_option(&self, understood: &[u16]) -> Option<u16> {
        self.options().flatten().find_map(|(number, _)| {
            (option::is_critical(number) && !understood.contains(&number)).then_some(number)
        })
    }
}

/// Iterator over a message's options. See [`Message::options`].
pub struct Options<'a> {
    rest: &'a [u8],
    number: u16,
}

impl<'a> Iterator for Options<'a> {
    type Item = Result<(u16, &'a [u8]), Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        match parse_option(self.rest, self.number) {
            Ok((number, value, rest)) => {
                self.number = number;
                self.rest = rest;
                Some(Ok((number, value)))
            }
            Err(e) => {
                self.rest = &[];
                Some(Err(e))
            }
        }
    }
}

/// Parse one option, returning its absolute number, its value, and the remaining bytes.
fn parse_option(bytes: &[u8], previous: u16) -> Result<(u16, &[u8], &[u8]), Error> {
    let head = bytes[0];
    if head == PAYLOAD_MARKER {
        return Err(Error::Malformed); // callers must stop at the marker
    }
    let mut cursor = 1usize;
    let delta = extend(head >> 4, bytes, &mut cursor)?;
    let length = extend(head & 0x0F, bytes, &mut cursor)?;

    let number = previous
        .checked_add(u16::try_from(delta).map_err(|_| Error::Malformed)?)
        .ok_or(Error::Malformed)?;
    let end = cursor
        .checked_add(length as usize)
        .ok_or(Error::Malformed)?;
    let value = bytes.get(cursor..end).ok_or(Error::Malformed)?;
    Ok((number, value, &bytes[end..]))
}

/// Resolve a 4-bit nibble to its value, consuming the extension bytes it announces.
///
/// 13 means "one more byte, plus 13"; 14 means "two more bytes, plus 269"; 15 is reserved
/// and only legal as part of the payload marker, which the caller has already excluded.
fn extend(nibble: u8, bytes: &[u8], cursor: &mut usize) -> Result<u32, Error> {
    match nibble {
        0..=12 => Ok(nibble as u32),
        13 => {
            let byte = *bytes.get(*cursor).ok_or(Error::Malformed)?;
            *cursor += 1;
            Ok(byte as u32 + 13)
        }
        14 => {
            let hi = *bytes.get(*cursor).ok_or(Error::Malformed)?;
            let lo = *bytes.get(*cursor + 1).ok_or(Error::Malformed)?;
            *cursor += 2;
            Ok(u16::from_be_bytes([hi, lo]) as u32 + 269)
        }
        _ => Err(Error::Malformed),
    }
}

/// Length of the option region: everything up to the payload marker or the end.
fn option_region_len(bytes: &[u8]) -> Result<usize, Error> {
    let mut offset = 0usize;
    let mut number = 0u16;
    while offset < bytes.len() {
        if bytes[offset] == PAYLOAD_MARKER {
            return Ok(offset);
        }
        let (next_number, _, rest) = parse_option(&bytes[offset..], number)?;
        number = next_number;
        offset = bytes.len() - rest.len();
    }
    Ok(bytes.len())
}

/// Decode an option value as an unsigned integer, most significant byte first.
fn decode_uint(value: &[u8]) -> Option<u32> {
    if value.len() > 4 {
        return None;
    }
    Some(value.iter().fold(0u32, |acc, &b| (acc << 8) | b as u32))
}

/// Minimal big-endian encoding of an unsigned option value: no leading zero bytes, and
/// zero is the empty string (RFC 7252 §3.2).
fn encode_uint(value: u32, out: &mut [u8; 4]) -> usize {
    let bytes = value.to_be_bytes();
    let first = bytes.iter().position(|&b| b != 0).unwrap_or(4);
    let len = 4 - first;
    out[..len].copy_from_slice(&bytes[first..]);
    len
}

/// Builds a CoAP message into a caller-supplied buffer.
///
/// Options **must** be added in ascending number order — delta coding cannot express a
/// step backwards, so an out-of-order option is [`Error::Malformed`] rather than a
/// silently corrupt message. Repeating the same number is allowed (delta 0), which is how
/// multi-segment Uri-Path and repeated Uri-Query are written.
pub struct Encoder<'a> {
    writer: Writer<'a>,
    last: u16,
    payload_started: bool,
}

impl<'a> Encoder<'a> {
    /// Begin a message. Writes the header and token immediately.
    pub fn new(
        buf: &'a mut [u8],
        ty: Type,
        code: u8,
        id: u16,
        token: &[u8],
    ) -> Result<Encoder<'a>, Error> {
        if token.len() > MAX_TOKEN_LEN {
            return Err(Error::Malformed);
        }
        let mut writer = Writer::new(buf);
        writer.push(0x40 | (ty.bits() << 4) | token.len() as u8)?;
        writer.push(code)?;
        writer.push((id >> 8) as u8)?;
        writer.push(id as u8)?;
        for byte in token {
            writer.push(*byte)?;
        }
        Ok(Encoder {
            writer,
            last: 0,
            payload_started: false,
        })
    }

    /// Begin a response to `request`, copying its token and message ID.
    ///
    /// A piggybacked response to a CON is an ACK; a response to a NON is a NON with a
    /// fresh message ID, so `id` is taken from the request only for the ACK case.
    pub fn respond(
        buf: &'a mut [u8],
        request: &Message<'_>,
        code: Code,
        id: u16,
    ) -> Result<Encoder<'a>, Error> {
        let (ty, id) = match request.ty {
            Type::Con => (Type::Ack, request.id),
            _ => (Type::Non, id),
        };
        Encoder::new(buf, ty, code.as_u8(), id, request.token)
    }

    /// Append an option. Numbers must not decrease.
    pub fn option(&mut self, number: u16, value: &[u8]) -> Result<(), Error> {
        if self.payload_started || number < self.last {
            return Err(Error::Malformed);
        }
        let delta = (number - self.last) as u32;
        let length = u32::try_from(value.len()).map_err(|_| Error::Malformed)?;

        let (delta_nibble, delta_ext) = nibble(delta);
        let (length_nibble, length_ext) = nibble(length);
        self.writer.push((delta_nibble << 4) | length_nibble)?;
        self.write_extension(delta_nibble, delta_ext)?;
        self.write_extension(length_nibble, length_ext)?;
        for byte in value {
            self.writer.push(*byte)?;
        }
        self.last = number;
        Ok(())
    }

    /// Write the 1- or 2-byte option-delta/length extension RFC 7252 §3.1 defines.
    ///
    /// The caller picked `nibble` from the same `extension`, so 13 implies it fits in a
    /// byte and 14 in two. `try_from` states that rather than leaving it to the reader:
    /// a mismatch is a caller bug and refusing beats writing a truncated option header
    /// that the server would then misparse.
    fn write_extension(&mut self, nibble: u8, extension: u32) -> Result<(), Error> {
        match nibble {
            13 => self
                .writer
                .push(u8::try_from(extension).map_err(|_| Error::Malformed)?),
            14 => {
                let [hi, lo] = u16::try_from(extension)
                    .map_err(|_| Error::Malformed)?
                    .to_be_bytes();
                self.writer.push(hi)?;
                self.writer.push(lo)
            }
            _ => Ok(()),
        }
    }

    /// Append an option whose value is an unsigned integer.
    pub fn option_uint(&mut self, number: u16, value: u32) -> Result<(), Error> {
        let mut scratch = [0u8; 4];
        let len = encode_uint(value, &mut scratch);
        self.option(number, &scratch[..len])
    }

    /// Append an option whose value is text.
    pub fn option_str(&mut self, number: u16, value: &str) -> Result<(), Error> {
        self.option(number, value.as_bytes())
    }

    /// Append one Uri-Path option per path segment: `/3/0/1` becomes three options.
    pub fn uri_path(&mut self, path: Path) -> Result<(), Error> {
        let mut digits = [0u8; 5];
        for id in path.ids() {
            let len = write_u16(*id, &mut digits);
            self.option(option::URI_PATH, &digits[..len])?;
        }
        Ok(())
    }

    /// Append the payload marker and the payload. Nothing may follow.
    pub fn payload(&mut self, data: &[u8]) -> Result<(), Error> {
        if data.is_empty() {
            return Ok(()); // a marker with no payload is a format error
        }
        self.writer.push(PAYLOAD_MARKER)?;
        for byte in data {
            self.writer.push(*byte)?;
        }
        self.payload_started = true;
        Ok(())
    }

    /// The bytes written so far.
    pub fn as_bytes(&self) -> &[u8] {
        self.writer.as_bytes()
    }

    /// Finish, returning the message length in bytes.
    pub fn finish(self) -> usize {
        self.writer.len()
    }
}

/// Split a value into the 4-bit nibble and the extension it announces.
fn nibble(value: u32) -> (u8, u32) {
    match value {
        0..=12 => (value as u8, 0),
        13..=268 => (13, value - 13),
        _ => (14, value - 269),
    }
}

/// Decimal-render a `u16` into `digits`, returning the length. Same reason as
/// [`Writer::push_u64`]: `core::fmt` is too expensive on AVR to reach for here.
fn write_u16(mut value: u16, digits: &mut [u8; 5]) -> usize {
    let mut scratch = [0u8; 5];
    let mut n = 0;
    loop {
        scratch[n] = b'0' + (value % 10) as u8;
        value /= 10;
        n += 1;
        if value == 0 {
            break;
        }
    }
    for i in 0..n {
        digits[i] = scratch[n - 1 - i];
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::response::codes;

    fn p(s: &str) -> Path {
        Path::parse(s).unwrap()
    }

    /// RFC 7252 Appendix A's first example: a GET for `/temperature`, CON, one-byte
    /// token, message ID 0x7d34. Pinned byte-for-byte.
    #[test]
    fn rfc_7252_appendix_a_request() {
        let bytes = [
            0x41, 0x01, 0x7d, 0x34, // ver 1, CON, TKL 1, GET, mid 0x7d34
            0x42, // token
            0xb4, b't', b'e', b'm', b'p', // Uri-Path, delta 11, len 4
        ];
        let mut extended = [0u8; 32];
        extended[..bytes.len()].copy_from_slice(&bytes);
        // Use the full "temperature" segment rather than the truncated one above.
        let mut buf = [0u8; 32];
        let mut enc = Encoder::new(&mut buf, Type::Con, method::GET, 0x7d34, &[0x42]).unwrap();
        enc.option_str(option::URI_PATH, "temperature").unwrap();
        let n = enc.finish();
        assert_eq!(
            &buf[..n],
            &[
                0x41, 0x01, 0x7d, 0x34, 0x42, 0xbb, b't', b'e', b'm', b'p', b'e', b'r', b'a', b't',
                b'u', b'r', b'e'
            ]
        );

        let msg = Message::decode(&buf[..n]).unwrap();
        assert_eq!(msg.ty, Type::Con);
        assert_eq!(msg.code, method::GET);
        assert_eq!(msg.id, 0x7d34);
        assert_eq!(msg.token, &[0x42]);
        assert_eq!(msg.option(option::URI_PATH).unwrap(), b"temperature");
        assert!(msg.payload.is_empty());
    }

    /// Appendix A's second example: the piggybacked 2.05 ACK carrying "22.3 C".
    #[test]
    fn rfc_7252_appendix_a_response() {
        let bytes = [
            0x61, 0x45, 0x7d, 0x34, // ver 1, ACK, TKL 1, 2.05, same mid
            0x42, // token
            0xFF, b'2', b'2', b'.', b'3', b' ', b'C',
        ];
        let msg = Message::decode(&bytes).unwrap();
        assert_eq!(msg.ty, Type::Ack);
        assert_eq!(msg.response_code(), codes::CONTENT);
        assert!(msg.is_response());
        assert_eq!(msg.token, &[0x42]);
        assert_eq!(msg.payload, b"22.3 C");

        // And it re-encodes to the same bytes.
        let mut buf = [0u8; 32];
        let mut enc =
            Encoder::new(&mut buf, Type::Ack, codes::CONTENT.as_u8(), 0x7d34, &[0x42]).unwrap();
        enc.payload(b"22.3 C").unwrap();
        let n = enc.finish();
        assert_eq!(&buf[..n], &bytes);
    }

    #[test]
    fn every_option_the_client_emits_round_trips() {
        let mut buf = [0u8; 256];
        let mut enc = Encoder::new(&mut buf, Type::Con, method::POST, 0xbeef, b"tok").unwrap();
        enc.option_uint(option::OBSERVE, 0).unwrap();
        enc.option_str(option::URI_PATH, "rd").unwrap();
        enc.option_uint(option::CONTENT_FORMAT, 11543).unwrap();
        enc.option_str(option::URI_QUERY, "ep=urn:imei:12345")
            .unwrap();
        enc.option_str(option::URI_QUERY, "lt=300").unwrap();
        enc.option_uint(option::ACCEPT, 11542).unwrap();
        enc.option_uint(option::BLOCK2, 0x0e).unwrap();
        enc.option_uint(option::BLOCK1, 0x1234).unwrap();
        enc.option_uint(option::SIZE1, 70_000).unwrap();
        enc.payload(b"body").unwrap();
        let n = enc.finish();

        let msg = Message::decode(&buf[..n]).unwrap();
        assert_eq!(msg.token, b"tok");
        assert_eq!(msg.option_uint(option::OBSERVE), Some(0));
        assert_eq!(msg.option(option::URI_PATH).unwrap(), b"rd");
        assert_eq!(msg.option_uint(option::CONTENT_FORMAT), Some(11543));
        assert_eq!(msg.option_uint(option::ACCEPT), Some(11542));
        assert_eq!(msg.option_uint(option::BLOCK2), Some(0x0e));
        assert_eq!(msg.option_uint(option::BLOCK1), Some(0x1234));
        assert_eq!(msg.option_uint(option::SIZE1), Some(70_000));
        assert_eq!(msg.payload, b"body");

        // Repeated options are preserved in order, which is what Uri-Query relies on.
        let queries: [&[u8]; 2] = [b"ep=urn:imei:12345", b"lt=300"];
        let mut seen = 0;
        for (number, value) in msg.options().flatten() {
            if number == option::URI_QUERY {
                assert_eq!(value, queries[seen]);
                seen += 1;
            }
        }
        assert_eq!(seen, 2);
    }

    /// Zero is the empty option value, and a 4-byte value survives. Getting the minimal
    /// encoding wrong is invisible until a server rejects Observe=0.
    #[test]
    fn unsigned_options_use_the_minimal_encoding() {
        for (value, expected_len) in [(0u32, 0usize), (1, 1), (255, 1), (256, 2), (70_000, 3)] {
            let mut buf = [0u8; 32];
            let mut enc = Encoder::new(&mut buf, Type::Non, method::GET, 1, &[]).unwrap();
            enc.option_uint(option::OBSERVE, value).unwrap();
            let n = enc.finish();
            let msg = Message::decode(&buf[..n]).unwrap();
            assert_eq!(msg.option(option::OBSERVE).unwrap().len(), expected_len);
            assert_eq!(msg.option_uint(option::OBSERVE), Some(value));
        }
    }

    /// Option numbers above 12 need the 13/14 extension forms in the delta *and* the
    /// length. Size1 is 60 and a long Uri-Query exercises both.
    #[test]
    fn extended_deltas_and_lengths_round_trip() {
        let long = "q="
            .as_bytes()
            .iter()
            .copied()
            .chain(core::iter::repeat_n(b'x', 300));
        let mut value = [0u8; 302];
        for (slot, byte) in value.iter_mut().zip(long) {
            *slot = byte;
        }
        let mut buf = [0u8; 512];
        let mut enc = Encoder::new(&mut buf, Type::Con, method::POST, 7, &[]).unwrap();
        enc.option(option::URI_QUERY, &value).unwrap();
        enc.option_uint(option::SIZE1, 1).unwrap();
        let n = enc.finish();

        let msg = Message::decode(&buf[..n]).unwrap();
        assert_eq!(msg.option(option::URI_QUERY).unwrap(), &value[..]);
        assert_eq!(msg.option_uint(option::SIZE1), Some(1));
    }

    #[test]
    fn uri_path_round_trips_as_a_path() {
        for text in ["/", "/3", "/3/0", "/3/0/1", "/3/0/6/0"] {
            let mut buf = [0u8; 64];
            let mut enc = Encoder::new(&mut buf, Type::Con, method::GET, 1, &[]).unwrap();
            enc.uri_path(p(text)).unwrap();
            let n = enc.finish();
            assert_eq!(
                Message::decode(&buf[..n]).unwrap().uri_path().unwrap(),
                p(text)
            );
        }
    }

    /// `/rd` and `/dp` are not numeric paths, so `uri_path` must refuse rather than
    /// invent one. The registration layer matches those segments itself.
    #[test]
    fn non_numeric_uri_paths_are_refused() {
        let mut buf = [0u8; 64];
        let mut enc = Encoder::new(&mut buf, Type::Con, method::POST, 1, &[]).unwrap();
        enc.option_str(option::URI_PATH, "rd").unwrap();
        let n = enc.finish();
        let msg = Message::decode(&buf[..n]).unwrap();
        assert_eq!(msg.uri_path(), Err(Error::Malformed));
        assert_eq!(msg.option(option::URI_PATH).unwrap(), b"rd");
    }

    #[test]
    fn responds_to_con_with_an_ack_and_to_non_with_a_non() {
        let mut req_buf = [0u8; 32];
        let mut enc = Encoder::new(&mut req_buf, Type::Con, method::GET, 0x1234, b"ab").unwrap();
        enc.uri_path(p("/3/0")).unwrap();
        let n = enc.finish();
        let request = Message::decode(&req_buf[..n]).unwrap();

        let mut buf = [0u8; 32];
        let ack = Encoder::respond(&mut buf, &request, codes::CONTENT, 999).unwrap();
        let n = ack.finish();
        let response = Message::decode(&buf[..n]).unwrap();
        assert_eq!(response.ty, Type::Ack);
        assert_eq!(
            response.id, 0x1234,
            "an ACK echoes the request's message ID"
        );
        assert_eq!(response.token, b"ab");

        let mut req_buf = [0u8; 32];
        let enc = Encoder::new(&mut req_buf, Type::Non, method::GET, 0x1234, b"ab").unwrap();
        let n = enc.finish();
        let request = Message::decode(&req_buf[..n]).unwrap();
        let mut buf = [0u8; 32];
        let non = Encoder::respond(&mut buf, &request, codes::CONTENT, 999).unwrap();
        let n = non.finish();
        let response = Message::decode(&buf[..n]).unwrap();
        assert_eq!(response.ty, Type::Non);
        assert_eq!(response.id, 999, "a NON response needs its own message ID");
    }

    #[test]
    fn empty_messages_are_bare_acks_and_rsts() {
        let ack = Message::decode(&[0x60, 0x00, 0x12, 0x34]).unwrap();
        assert!(ack.is_empty());
        assert_eq!(ack.ty, Type::Ack);
        assert_eq!(ack.id, 0x1234);

        let rst = Message::decode(&[0x70, 0x00, 0x12, 0x34]).unwrap();
        assert_eq!(rst.ty, Type::Rst);
        assert!(rst.is_empty());
    }

    #[test]
    fn rejects_what_rfc_7252_forbids() {
        for (bad, why) in [
            (&[0x41, 0x01, 0x7d][..], "truncated header"),
            (&[0x81, 0x01, 0x00, 0x01][..], "version 2"),
            (&[0x01, 0x01, 0x00, 0x01][..], "version 0"),
            (
                &[0x49, 0x01, 0x00, 0x01, 1, 2, 3, 4, 5, 6, 7, 8, 9][..],
                "token length 9",
            ),
            (&[0x41, 0x01, 0x00, 0x01][..], "token announced but absent"),
            (
                &[0x40, 0x01, 0x00, 0x01, 0xFF][..],
                "payload marker, no payload",
            ),
            (
                &[0x41, 0x00, 0x00, 0x01, 0x42][..],
                "empty message with a token",
            ),
            (
                &[0x40, 0x00, 0x00, 0x01, 0xFF, 1][..],
                "empty message with a payload",
            ),
            (
                &[0x40, 0x01, 0x00, 0x01, 0xb4, b'a'][..],
                "option runs past the end",
            ),
            (
                &[0x40, 0x01, 0x00, 0x01, 0xf0][..],
                "reserved 15 in the delta nibble",
            ),
            (
                &[0x40, 0x01, 0x00, 0x01, 0x0d][..],
                "extension byte announced but absent",
            ),
        ] {
            assert_eq!(
                Message::decode(bad),
                Err(Error::Malformed),
                "accepted: {why}"
            );
        }
    }

    /// Delta coding cannot step backwards, so an out-of-order option must be refused
    /// rather than silently written as a huge delta.
    #[test]
    fn options_must_be_added_in_ascending_order() {
        let mut buf = [0u8; 64];
        let mut enc = Encoder::new(&mut buf, Type::Con, method::POST, 1, &[]).unwrap();
        enc.option_str(option::URI_QUERY, "lt=300").unwrap();
        assert_eq!(
            enc.option_str(option::URI_PATH, "rd"),
            Err(Error::Malformed),
            "Uri-Path (11) after Uri-Query (15)"
        );
        // The same number twice is fine: that is how repeated options are written.
        assert!(enc.option_str(option::URI_QUERY, "b=U").is_ok());
    }

    #[test]
    fn a_short_buffer_is_reported_rather_than_truncating() {
        let mut buf = [0u8; 7]; // header (4) + token (3), nothing left for an option
        let mut enc = Encoder::new(&mut buf, Type::Con, method::GET, 1, b"tok").unwrap();
        assert_eq!(
            enc.option_str(option::URI_PATH, "temperature"),
            Err(Error::BufferTooSmall)
        );
        let mut tiny = [0u8; 3];
        assert_eq!(
            Encoder::new(&mut tiny, Type::Con, method::GET, 1, &[]).map(|_| ()),
            Err(Error::BufferTooSmall)
        );
    }

    #[test]
    fn a_token_longer_than_eight_bytes_is_refused() {
        let mut buf = [0u8; 64];
        assert_eq!(
            Encoder::new(&mut buf, Type::Con, method::GET, 1, &[0; 9]).map(|_| ()),
            Err(Error::Malformed)
        );
    }

    /// RFC 7252 §5.4.1: unknown critical options must be rejected, unknown elective
    /// options ignored. The parity of the option number is the whole rule.
    #[test]
    fn unknown_critical_options_are_detected_and_elective_ones_are_not() {
        let mut buf = [0u8; 64];
        let mut enc = Encoder::new(&mut buf, Type::Con, method::GET, 1, &[]).unwrap();
        enc.option_str(option::URI_PATH, "3").unwrap(); // 11, critical
        enc.option_uint(option::MAX_AGE, 60).unwrap(); // 14, elective
        let n = enc.finish();
        let msg = Message::decode(&buf[..n]).unwrap();

        assert_eq!(msg.unknown_critical_option(&[option::URI_PATH]), None);
        assert_eq!(
            msg.unknown_critical_option(&[]),
            Some(option::URI_PATH),
            "an unknown critical option is reported"
        );
        assert!(option::is_critical(option::URI_PATH));
        assert!(!option::is_critical(option::MAX_AGE));
        assert!(option::is_critical(option::BLOCK1));
        assert!(!option::is_critical(option::OBSERVE));
    }

    /// A message the decoder accepted must survive a second round through the encoder
    /// unchanged. This is the property a fuzzer will hammer at M11-02.
    #[test]
    fn decode_encode_is_idempotent() {
        let original = [
            0x54, 0x02, 0xab, 0xcd, 0xde, 0xad, 0xbe, 0xef, // CON POST, 4-byte token
            0xb2, b'r', b'd', // Uri-Path: rd
            0x44, b'e', b'p', b'=', b'x', // Uri-Query (delta 4 from 11), length 4
            0xFF, b'<', b'/', b'3', b'>',
        ];
        let msg = Message::decode(&original).unwrap();
        let mut buf = [0u8; 64];
        let mut enc = Encoder::new(&mut buf, msg.ty, msg.code, msg.id, msg.token).unwrap();
        for option in msg.options() {
            let (number, value) = option.unwrap();
            enc.option(number, value).unwrap();
        }
        enc.payload(msg.payload).unwrap();
        let n = enc.finish();
        assert_eq!(&buf[..n], &original);
    }
}
