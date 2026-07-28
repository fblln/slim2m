//! Register, Update and De-register request construction (Transport §6.4.3).
//!
//! The registration interface is a URI query string plus a CoRE Link payload:
//!
//! ```text
//! Register    POST   /rd?ep={name}&lt={lifetime}&lwm2m={version}&b={binding}&Q&sms={MSISDN}&pid={id}
//! Update      POST   /{location}?lt={lifetime}&b={binding}&Q&sms={MSISDN}
//! De-register DELETE /{location}
//! ```
//!
//! Everything here writes into a caller-supplied buffer and adds no dependency, so the
//! bytes a server will see are testable before any CoAP crate is wired in. The payload is
//! built with [`crate::link::LinkList`].

use crate::{link::Writer, Error};

/// LwM2M protocol version, sent as the `lwm2m` query parameter.
///
/// 1.0 is deliberately absent: it is out of scope (`CONFORMANCE.md` §9), and offering it
/// would imply TLV and legacy JSON support we do not have.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Version {
    /// LwM2M 1.1.
    V1_1,
    /// LwM2M 1.2.
    #[default]
    V1_2,
}

impl Version {
    /// The wire form: `"1.1"` or `"1.2"`.
    pub fn as_str(self) -> &'static str {
        match self {
            Version::V1_1 => "1.1",
            Version::V1_2 => "1.2",
        }
    }
}

/// Transport binding, sent as the `b` query parameter.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Binding {
    /// UDP — the only binding this client implements.
    #[default]
    Udp,
    /// TCP.
    Tcp,
    /// SMS.
    Sms,
    /// Non-IP (3GPP CIoT or LoRaWAN).
    NonIp,
    /// MQTT.
    Mqtt,
    /// HTTP.
    Http,
}

impl Binding {
    pub(crate) const fn index(self) -> u8 {
        match self {
            Binding::Udp => 0,
            Binding::Tcp => 1,
            Binding::Sms => 2,
            Binding::NonIp => 3,
            Binding::Mqtt => 4,
            Binding::Http => 5,
        }
    }

    pub(crate) const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            b'U' => Some(Binding::Udp),
            b'T' => Some(Binding::Tcp),
            b'S' => Some(Binding::Sms),
            b'N' => Some(Binding::NonIp),
            b'M' => Some(Binding::Mqtt),
            b'H' => Some(Binding::Http),
            _ => None,
        }
    }

    /// The single-letter wire form.
    pub fn as_str(self) -> &'static str {
        match self {
            Binding::Udp => "U",
            Binding::Tcp => "T",
            Binding::Sms => "S",
            Binding::NonIp => "N",
            Binding::Mqtt => "M",
            Binding::Http => "H",
        }
    }
}

/// Parameters for a Register request (Transport table 6.4.3.-1).
#[derive(Clone, Copy, Debug)]
pub struct RegisterParams<'a> {
    /// `ep` — Endpoint Client Name. Mandatory.
    pub endpoint: &'a str,
    /// `lt` — requested lifetime in seconds. Omitted when `None`, letting the server apply
    /// its default.
    pub lifetime_s: Option<u32>,
    /// `lwm2m` — protocol version.
    pub version: Version,
    /// `b` — binding mode.
    pub binding: Binding,
    /// `Q` — advertise Queue Mode. A valueless flag, not `Q=true`.
    pub queue_mode: bool,
    /// `sms` — MSISDN. Per Transport §6.4.3 the format is per 3GPP 23.003, with **no
    /// leading `+`** before the country code.
    pub sms_number: Option<&'a str>,
    /// `pid` — Profile ID (1.2).
    pub profile_id: Option<&'a str>,
}

impl<'a> RegisterParams<'a> {
    /// Minimal parameters: an endpoint name, version 1.2, UDP binding.
    pub fn new(endpoint: &'a str) -> RegisterParams<'a> {
        RegisterParams {
            endpoint,
            lifetime_s: None,
            version: Version::default(),
            binding: Binding::default(),
            queue_mode: false,
            sms_number: None,
            profile_id: None,
        }
    }
}

/// Parameters a registration Update may change (Transport table 6.4.3.-2).
///
/// Every field is optional: an Update with no parameters and no payload is the normal
/// keep-alive, and is also how a Queue Mode client says it is awake.
#[derive(Clone, Copy, Debug, Default)]
pub struct UpdateParams<'a> {
    /// `lt` — new lifetime.
    pub lifetime_s: Option<u32>,
    /// `b` — new binding.
    pub binding: Option<Binding>,
    /// `Q` — re-advertise Queue Mode.
    pub queue_mode: bool,
    /// `sms` — new MSISDN.
    pub sms_number: Option<&'a str>,
}

/// Write the Register query string, without a leading `?`.
///
/// Parameter order follows the specification's own table so a capture is comparable
/// against its example.
pub fn write_register_query(params: &RegisterParams<'_>, w: &mut Writer<'_>) -> Result<(), Error> {
    validate_endpoint_name(params.endpoint)?;
    w.push_str("ep=")?;
    push_query_value(w, params.endpoint)?;

    if let Some(lifetime) = params.lifetime_s {
        w.push_str("&lt=")?;
        w.push_u64(lifetime as u64)?;
    }
    w.push_str("&lwm2m=")?;
    w.push_str(params.version.as_str())?;
    w.push_str("&b=")?;
    w.push_str(params.binding.as_str())?;
    if params.queue_mode {
        w.push_str("&Q")?;
    }
    if let Some(sms) = params.sms_number {
        w.push_str("&sms=")?;
        push_query_value(w, sms)?;
    }
    if let Some(pid) = params.profile_id {
        validate_profile_id(pid)?;
        w.push_str("&pid=")?;
        push_query_value(w, pid)?;
    }
    Ok(())
}

/// Validate one Core §6.2.1 Profile ID.
///
/// A registration may carry several `pid` query options; this function validates the
/// value of one option in either dynamic-hash, OMNA, or vendor form.
pub fn validate_profile_id(value: &str) -> Result<(), Error> {
    let Some((prefix, identifier)) = value.split_once(':') else {
        return Err(Error::Malformed);
    };
    let valid = if prefix == "oma" || prefix == "v" {
        !identifier.is_empty()
            && identifier
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    } else {
        !prefix.is_empty()
            && prefix.bytes().all(|byte| byte.is_ascii_digit())
            && !identifier.is_empty()
            && identifier
                .bytes()
                .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    };
    if valid {
        Ok(())
    } else {
        Err(Error::Malformed)
    }
}

/// Validate the recommended Endpoint Client Name URNs from Core §7.4.1.
///
/// The specification also permits arbitrary strings and other URI/URN schemes, so those
/// remain legal. Names using one of the standardized or deprecated LwM2M prefixes are
/// checked strictly enough to prevent sending a malformed claimed hardware identity.
pub fn validate_endpoint_name(name: &str) -> Result<(), Error> {
    if name.is_empty()
        || name
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b' ')
    {
        return Err(Error::Malformed);
    }
    let valid = if let Some(value) = name.strip_prefix("urn:uuid:") {
        uuid(value)
    } else if let Some(value) = name.strip_prefix("urn:dev:ops:") {
        dev_ops(value)
    } else if let Some(value) = name.strip_prefix("urn:dev:os:") {
        dev_os(value)
    } else if let Some(value) = name.strip_prefix("urn:gsma:imei:") {
        grouped(value, &[8, 6, 1], u8::is_ascii_digit)
    } else if let Some(value) = name.strip_prefix("urn:3gpp2:meid:") {
        grouped(value, &[8, 6], u8::is_ascii_hexdigit)
    } else if let Some(value) = name.strip_prefix("urn:imei:") {
        exact(value, 15, u8::is_ascii_digit)
    } else if let Some(value) = name.strip_prefix("urn:esn:") {
        exact(value, 8, u8::is_ascii_hexdigit)
    } else if let Some(value) = name.strip_prefix("urn:meid:") {
        exact(value, 14, u8::is_ascii_hexdigit)
    } else if let Some(rest) = name.strip_prefix("urn:") {
        generic_urn(rest)
    } else {
        true
    };
    if valid {
        Ok(())
    } else {
        Err(Error::Malformed)
    }
}

fn uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

fn dev_os(value: &str) -> bool {
    let Some((pen, serial)) = value.split_once('-') else {
        return false;
    };
    positive_number(pen) && identifier(serial, true)
}

fn dev_ops(value: &str) -> bool {
    let Some((pen, rest)) = value.split_once('-') else {
        return false;
    };
    let Some((product, serial)) = rest.split_once('-') else {
        return false;
    };
    positive_number(pen) && identifier(product, false) && identifier(serial, true)
}

fn positive_number(value: &str) -> bool {
    value
        .as_bytes()
        .first()
        .is_some_and(|first| matches!(first, b'1'..=b'9'))
        && value.bytes().all(|byte| byte.is_ascii_digit())
}

fn identifier(value: &str, dash: bool) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'.' || (dash && byte == b'-'))
}

fn grouped(value: &str, lengths: &[usize], predicate: fn(&u8) -> bool) -> bool {
    let mut groups = value.split('-');
    for length in lengths {
        let Some(group) = groups.next() else {
            return false;
        };
        if !exact(group, *length, predicate) {
            return false;
        }
    }
    groups.next().is_none()
}

fn exact(value: &str, length: usize, predicate: fn(&u8) -> bool) -> bool {
    value.len() == length && value.as_bytes().iter().all(predicate)
}

fn generic_urn(value: &str) -> bool {
    let Some((nid, nss)) = value.split_once(':') else {
        return false;
    };
    (2..=32).contains(&nid.len())
        && nid
            .bytes()
            .enumerate()
            .all(|(index, byte)| byte.is_ascii_alphanumeric() || (index > 0 && byte == b'-'))
        && !nid.ends_with('-')
        && !nss.is_empty()
}

/// Write the Update query string, without a leading `?`.
///
/// Returns `Ok(())` having written nothing when no parameters are set — the caller then
/// sends the POST with no query at all, which is the common keep-alive.
pub fn write_update_query(params: &UpdateParams<'_>, w: &mut Writer<'_>) -> Result<(), Error> {
    let mut first = true;

    if let Some(lifetime) = params.lifetime_s {
        separator(w, &mut first)?;
        w.push_str("lt=")?;
        w.push_u64(lifetime as u64)?;
    }
    if let Some(binding) = params.binding {
        separator(w, &mut first)?;
        w.push_str("b=")?;
        w.push_str(binding.as_str())?;
    }
    if params.queue_mode {
        separator(w, &mut first)?;
        w.push(b'Q')?;
    }
    if let Some(sms) = params.sms_number {
        separator(w, &mut first)?;
        w.push_str("sms=")?;
        push_query_value(w, sms)?;
    }
    Ok(())
}

/// Emit `&` before every parameter but the first.
///
/// A free function rather than a closure: a closure taking `&mut Writer<'_>` gets one
/// inferred lifetime for its parameter, so calling it with several different reborrows in
/// the same body can fail to borrow-check. This form has no such ambiguity.
fn separator(w: &mut Writer<'_>, first: &mut bool) -> Result<(), Error> {
    if *first {
        *first = false;
        Ok(())
    } else {
        w.push(b'&')
    }
}

/// Percent-encode only what would actually break the query.
///
/// Endpoint Client Names are only loosely constrained by Core §7.4.1 — in practice they
/// are URNs, IMEIs, MAC addresses or vendor strings.
///
/// # Why not encode conservatively
///
/// An earlier version encoded everything outside RFC 3986's *unreserved* set, on the
/// reasoning that over-encoding is always valid. **Testing against Eclipse Leshan showed
/// it is not.** `ep=urn%3Aslim2m%3Alive` registers, but the server stores the name
/// verbatim — it does not percent-decode the query value — so the client appears under a
/// mangled identity that its own management API then cannot address.
///
/// RFC 3986 is clear that this encoding was never needed: a query is `*( pchar / "/" /
/// "?" )` and `pchar` includes `:` and `@` alongside the sub-delims. So a URN's colons
/// belong in the query as they are, which is also what every other LwM2M client sends.
///
/// What still must be encoded, legal or not: `&` and `=` because they are *our*
/// separators, `%` because it introduces an escape, `+` because too many decoders read it
/// as a space, and anything non-ASCII or non-printable.
fn push_query_value(w: &mut Writer<'_>, value: &str) -> Result<(), Error> {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for byte in value.as_bytes() {
        let safe = byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'-' | b'.' | b'_' | b'~'          // unreserved
                    | b':' | b'@'                  // pchar, and what URNs are made of
                    | b'!' | b'$' | b'\'' | b'(' | b')' | b'*' | b',' | b';' // sub-delims
                    | b'/' | b'?' // explicitly allowed in a query
            );
        if safe {
            w.push(*byte)?;
        } else {
            w.push(b'%')?;
            w.push(HEX[(byte >> 4) as usize])?;
            w.push(HEX[(byte & 0x0F) as usize])?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{link::LinkList, Path};

    fn query_of(params: &RegisterParams<'_>, scratch: &mut [u8; 256]) -> usize {
        let mut w = Writer::new(scratch);
        write_register_query(params, &mut w).unwrap();
        w.len()
    }

    fn as_str(buf: &[u8], n: usize) -> &str {
        core::str::from_utf8(&buf[..n]).unwrap()
    }

    /// Transport §6.4.3's own example exchange:
    /// `POST /rd?ep=example-client&lwm2m=1.1&lt=86400`
    ///
    /// Our parameter order follows the table (`ep`, `lt`, `lwm2m`, `b`, …) rather than the
    /// figure's order, and we always send `b` — both are valid; query parameters are
    /// unordered and `b` is legitimate to state explicitly.
    #[test]
    fn reproduces_the_specs_example_parameters() {
        let params = RegisterParams {
            lifetime_s: Some(86_400),
            version: Version::V1_1,
            ..RegisterParams::new("example-client")
        };
        let mut buf = [0u8; 256];
        let n = query_of(&params, &mut buf);
        assert_eq!(as_str(&buf, n), "ep=example-client&lt=86400&lwm2m=1.1&b=U");
    }

    /// And the payload from the same figure. Note the specification's own example prints
    /// `</2/0></2/1>` — a missing comma. We emit the comma; see CONFORMANCE.md.
    #[test]
    fn reproduces_the_specs_example_payload() {
        let mut buf = [0u8; 128];
        let mut list = LinkList::new(&mut buf);
        for object in ["/1/1", "/1/2", "/2/0", "/2/1", "/3/0", "/4/0"] {
            list.push(Path::parse(object).unwrap()).unwrap();
        }
        assert_eq!(list.as_str(), "</1/1>,</1/2>,</2/0>,</2/1>,</3/0>,</4/0>");
    }

    #[test]
    fn minimal_register_omits_optional_parameters() {
        let mut buf = [0u8; 256];
        let n = query_of(
            &RegisterParams::new("urn:dev:ow:10e2073a01080063"),
            &mut buf,
        );
        assert_eq!(
            as_str(&buf, n),
            "ep=urn:dev:ow:10e2073a01080063&lwm2m=1.2&b=U",
            "no lt, no Q, no sms, no pid — and a URN's colons are sent as they are"
        );
    }

    #[test]
    fn queue_mode_is_a_valueless_flag() {
        let params = RegisterParams {
            queue_mode: true,
            ..RegisterParams::new("dev")
        };
        let mut buf = [0u8; 256];
        let n = query_of(&params, &mut buf);
        assert_eq!(
            as_str(&buf, n),
            "ep=dev&lwm2m=1.2&b=U&Q",
            "not Q=true or Q=1"
        );
    }

    #[test]
    fn all_parameters_together() {
        let params = RegisterParams {
            endpoint: "dev-01",
            lifetime_s: Some(300),
            version: Version::V1_2,
            binding: Binding::Udp,
            queue_mode: true,
            sms_number: Some("447700900123"),
            profile_id: Some("oma:1"),
        };
        let mut buf = [0u8; 256];
        let n = query_of(&params, &mut buf);
        assert_eq!(
            as_str(&buf, n),
            "ep=dev-01&lt=300&lwm2m=1.2&b=U&Q&sms=447700900123&pid=oma:1"
        );
    }

    /// Encode what would break the query, and nothing else.
    ///
    /// The "and nothing else" half is not pedantry: over-encoding a URN's colons made
    /// Eclipse Leshan register the client under a mangled identity its own API could not
    /// then address. See `push_query_value`.
    #[test]
    fn endpoint_names_encode_only_what_would_break_the_query() {
        let params = RegisterParams::new("my-device&2");
        let mut buf = [0u8; 256];
        let n = query_of(&params, &mut buf);
        assert_eq!(
            as_str(&buf, n),
            "ep=my-device%262&lwm2m=1.2&b=U",
            "ampersand must not break the query"
        );

        // The forms real devices actually use survive intact.
        for name in [
            "urn:imei:000000000000001",
            "urn:uuid:F81D4FAE-7DEC-11D0-A765-00A0C91E6BF6",
            "01:23:45:67:89:AB",
            "device@example.com",
        ] {
            // No `format!`: this crate is no_std with no allocator.
            let n = query_of(&RegisterParams::new(name), &mut buf);
            let text = as_str(&buf, n);
            let rest = text.strip_prefix("ep=").expect("ep comes first");
            assert!(
                rest.starts_with(name) && rest.as_bytes()[name.len()] == b'&',
                "{name} should survive unencoded, got {text}"
            );
        }

        // And the genuinely dangerous characters still go.
        let n = query_of(&RegisterParams::new("a=b&c%d+e"), &mut buf);
        assert_eq!(as_str(&buf, n), "ep=a%3Db%26c%25d%2Be&lwm2m=1.2&b=U");
    }

    #[test]
    fn recommended_and_legacy_endpoint_urn_forms_are_validated() {
        for name in [
            "urn:uuid:550e8400-e29b-41d4-a716-446655440000",
            "urn:dev:ops:32473-Refrigerator-5002",
            "urn:dev:os:32473-12-34-56",
            "urn:gsma:imei:90420156-025763-0",
            "urn:3gpp2:meid:A1000009-2179F1",
            "urn:imei:490154203237518",
            "urn:esn:80ABCDEF",
            "urn:meid:A10000092179F1",
        ] {
            assert_eq!(validate_endpoint_name(name), Ok(()), "{name}");
        }
        // Other strings and registered URN namespaces remain legal by §7.4.1.
        assert_eq!(validate_endpoint_name("fleet-device-7"), Ok(()));
        assert_eq!(validate_endpoint_name("urn:example:device-7"), Ok(()));
    }

    #[test]
    fn profile_id_abnf_is_enforced() {
        for valid in ["6:1234abcd", "oma:standard-profile", "v:Vendor-42"] {
            assert_eq!(validate_profile_id(valid), Ok(()), "{valid}");
        }
        for invalid in [
            "",
            "6:",
            ":abcd",
            "sha:1234",
            "6:1234ABCD",
            "oma:",
            "v:has space",
        ] {
            assert_eq!(
                validate_profile_id(invalid),
                Err(Error::Malformed),
                "{invalid}"
            );
        }
    }

    #[test]
    fn malformed_claimed_hardware_urns_are_refused_locally() {
        for name in [
            "",
            "has a space",
            "urn:uuid:550e8400-e29b-41d4-a716",
            "urn:dev:ops:0-product-serial",
            "urn:dev:ops:32473-product",
            "urn:dev:os:032473-serial",
            "urn:gsma:imei:90420156-025763",
            "urn:imei:49015420323751x",
            "urn:esn:123",
            "urn:meid:A10000092179F",
            "urn:no-nss",
        ] {
            assert_eq!(
                validate_endpoint_name(name),
                Err(Error::Malformed),
                "{name}"
            );
        }
    }

    #[test]
    fn an_empty_endpoint_is_refused_locally() {
        let mut buf = [0u8; 64];
        let mut w = Writer::new(&mut buf);
        assert_eq!(
            write_register_query(&RegisterParams::new(""), &mut w),
            Err(Error::Malformed),
            "ep is mandatory; sending it empty can only earn a 4.00"
        );
    }

    #[test]
    fn a_short_buffer_is_reported() {
        let mut buf = [0u8; 8];
        let mut w = Writer::new(&mut buf);
        assert_eq!(
            write_register_query(&RegisterParams::new("a-long-endpoint-name"), &mut w),
            Err(Error::BufferTooSmall)
        );
    }

    #[test]
    fn empty_update_writes_nothing() {
        let mut buf = [0u8; 64];
        let mut w = Writer::new(&mut buf);
        write_update_query(&UpdateParams::default(), &mut w).unwrap();
        assert_eq!(w.len(), 0, "the plain keep-alive carries no query at all");
    }

    #[test]
    fn update_separators_are_placed_correctly() {
        let mut buf = [0u8; 64];
        let n = {
            let mut w = Writer::new(&mut buf);
            write_update_query(
                &UpdateParams {
                    lifetime_s: Some(600),
                    ..Default::default()
                },
                &mut w,
            )
            .unwrap();
            w.len()
        };
        assert_eq!(as_str(&buf, n), "lt=600", "no leading &");

        let mut buf = [0u8; 64];
        let n = {
            let mut w = Writer::new(&mut buf);
            write_update_query(
                &UpdateParams {
                    lifetime_s: Some(600),
                    binding: Some(Binding::Udp),
                    queue_mode: true,
                    sms_number: Some("447700900123"),
                },
                &mut w,
            )
            .unwrap();
            w.len()
        };
        assert_eq!(as_str(&buf, n), "lt=600&b=U&Q&sms=447700900123");

        // Queue mode alone must not emit a leading separator either.
        let mut buf = [0u8; 64];
        let n = {
            let mut w = Writer::new(&mut buf);
            write_update_query(
                &UpdateParams {
                    queue_mode: true,
                    ..Default::default()
                },
                &mut w,
            )
            .unwrap();
            w.len()
        };
        assert_eq!(as_str(&buf, n), "Q");
    }

    #[test]
    fn version_and_binding_wire_forms() {
        assert_eq!(Version::V1_1.as_str(), "1.1");
        assert_eq!(Version::V1_2.as_str(), "1.2");
        assert_eq!(Version::default(), Version::V1_2);
        assert_eq!(Binding::Udp.as_str(), "U");
        assert_eq!(Binding::Tcp.as_str(), "T");
        assert_eq!(Binding::Sms.as_str(), "S");
        assert_eq!(Binding::NonIp.as_str(), "N");
    }
}
