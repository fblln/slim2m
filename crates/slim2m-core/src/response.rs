//! CoAP response codes, from the tables in Transport TS §6.7.
//!
//! Those tables are prescriptive, not advisory: *"These are the only valid response codes
//! defined in the LwM2M Enabler."* Getting them wrong is the most visible kind of
//! non-conformance, because a server sees it on every request.
//!
//! This module has no CoAP dependency — a response code is a byte — so the mapping is
//! testable now and independent of whichever CoAP crate the host layer ends up using.

use crate::{model::Operation, Error};

/// A CoAP response code, as class and detail: `2.05` is class 2, detail 5.
///
/// Encoded on the wire as `class << 5 | detail`, per RFC 7252 §3.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Code {
    /// Class, 2 for success, 4 for client error, 5 for server error.
    pub class: u8,
    /// Detail within the class.
    pub detail: u8,
}

impl Code {
    /// Construct from class and detail.
    pub const fn new(class: u8, detail: u8) -> Code {
        Code { class, detail }
    }

    /// The single-byte wire encoding.
    pub const fn as_u8(self) -> u8 {
        (self.class << 5) | (self.detail & 0x1F)
    }

    /// Decode from the wire encoding.
    pub const fn from_u8(byte: u8) -> Code {
        Code {
            class: byte >> 5,
            detail: byte & 0x1F,
        }
    }

    /// Whether this is a 2.xx success.
    pub const fn is_success(self) -> bool {
        self.class == 2
    }

    /// Whether this is a 4.xx client error.
    pub const fn is_client_error(self) -> bool {
        self.class == 4
    }

    /// Whether this is a 5.xx server error.
    pub const fn is_server_error(self) -> bool {
        self.class == 5
    }
}

/// The codes LwM2M actually uses. Named so call sites read like the spec tables.
pub mod codes {
    use super::Code;

    /// 2.01 — Register and Create succeeded.
    pub const CREATED: Code = Code::new(2, 1);
    /// 2.02 — Delete and De-register succeeded.
    pub const DELETED: Code = Code::new(2, 2);
    /// 2.04 — Write, Execute, Write-Attributes, Update, Bootstrap-Write succeeded.
    pub const CHANGED: Code = Code::new(2, 4);
    /// 2.05 — Read and Discover succeeded; payload follows.
    pub const CONTENT: Code = Code::new(2, 5);
    /// 2.31 — block-wise transfer: send the next block.
    pub const CONTINUE: Code = Code::new(2, 31);

    /// 4.00 — malformed request or inconsistent payload.
    pub const BAD_REQUEST: Code = Code::new(4, 0);
    /// 4.01 — access control denied.
    pub const UNAUTHORIZED: Code = Code::new(4, 1);
    /// 4.02 — a critical option in the request was not understood (RFC 7252 §5.4.1).
    pub const BAD_OPTION: Code = Code::new(4, 2);
    /// 4.03 — registration of this endpoint name is not allowed.
    pub const FORBIDDEN: Code = Code::new(4, 3);
    /// 4.04 — no such path.
    pub const NOT_FOUND: Code = Code::new(4, 4);
    /// 4.05 — the operation is not permitted on this target.
    pub const METHOD_NOT_ALLOWED: Code = Code::new(4, 5);
    /// 4.06 — none of the preferred Content-Formats can be produced.
    pub const NOT_ACCEPTABLE: Code = Code::new(4, 6);
    /// 4.08 — block-wise request incomplete.
    pub const ENTITY_INCOMPLETE: Code = Code::new(4, 8);
    /// 4.09 — the registration cannot be used to determine the object list.
    pub const CONFLICT: Code = Code::new(4, 9);
    /// 4.12 — client and server LwM2M versions are incompatible.
    pub const PRECONDITION_FAILED: Code = Code::new(4, 12);
    /// 4.13 — request payload too large.
    pub const ENTITY_TOO_LARGE: Code = Code::new(4, 13);
    /// 4.15 — unsupported Content-Format.
    pub const UNSUPPORTED_FORMAT: Code = Code::new(4, 15);

    /// 5.00 — the client failed internally.
    pub const INTERNAL_ERROR: Code = Code::new(5, 0);
    /// 5.01 — not implemented.
    pub const NOT_IMPLEMENTED: Code = Code::new(5, 1);
    /// 5.03 — temporarily unable to serve.
    pub const SERVICE_UNAVAILABLE: Code = Code::new(5, 3);
}

/// The success code for a Device Management operation (Transport §6.7 table 6.7.-3).
///
/// Note that success is *not* uniformly 2.04 — Read and Discover answer 2.05 because they
/// carry a payload, Create answers 2.01, Delete answers 2.02. Returning 2.04 everywhere is
/// a common and immediately visible bug.
pub fn success_for(op: Operation) -> Code {
    match op {
        Operation::Read | Operation::Discover => codes::CONTENT,
        Operation::Create => codes::CREATED,
        Operation::Delete => codes::DELETED,
        Operation::Write | Operation::Execute | Operation::WriteAttributes => codes::CHANGED,
    }
}

/// Map an internal error to the response code for `op`.
///
/// Only codes that operation's table permits are produced. Where the tables disagree
/// between operations, the operation decides: an unsupported Content-Format is 4.15 on
/// Write and Create, but 4.06 Not Acceptable on Read and Discover, because on a read the
/// client could not *produce* the requested format rather than failing to consume one.
pub fn error_for(op: Operation, error: Error) -> Code {
    match error {
        Error::NotFound => codes::NOT_FOUND,
        Error::NotAllowed => codes::METHOD_NOT_ALLOWED,
        Error::Unauthorized => codes::UNAUTHORIZED,
        Error::Malformed | Error::TypeMismatch => codes::BAD_REQUEST,
        Error::UnsupportedFormat => match op {
            // Reading: we cannot generate what was asked for.
            Operation::Read | Operation::Discover => codes::NOT_ACCEPTABLE,
            // Writing: we cannot parse what arrived.
            _ => codes::UNSUPPORTED_FORMAT,
        },
        // A full fixed-capacity object is our failure, not the server's request being
        // wrong — hence 5.00 rather than a 4.xx. See `Object::create`.
        Error::CapacityExceeded => codes::INTERNAL_ERROR,
        Error::BufferTooSmall => codes::INTERNAL_ERROR,
        Error::ResourceUnavailable => codes::SERVICE_UNAVAILABLE,
        Error::Unimplemented => codes::NOT_IMPLEMENTED,
    }
    // Deliberately no wildcard arm. `Error` is `#[non_exhaustive]` to downstream crates but
    // exhaustive here, so adding a variant fails this match at compile time — which is the
    // point: a new error must be mapped to a response code on purpose, not defaulted.
}

/// Registration-interface codes the client *receives* (Transport §6.7 table 6.7.-2).
///
/// The other direction from [`error_for`]: here the server answers and the client must
/// interpret. Used to turn a response into a [`crate::machine::Input`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RegistrationOutcome {
    /// 2.01 Created for Register, 2.04 Changed for Update, 2.02 Deleted for De-register.
    Accepted,
    /// A 4.xx the client should not simply retry — the request itself was wrong.
    Rejected,
    /// 4.12: LwM2M versions are incompatible. Retrying is pointless.
    VersionMismatch,
    /// Anything else, including 5.xx: the server may recover, so retry with backoff.
    Retry,
}

/// Classify a Register response code.
pub fn classify_register(code: Code) -> RegistrationOutcome {
    match code {
        codes::CREATED => RegistrationOutcome::Accepted,
        codes::PRECONDITION_FAILED => RegistrationOutcome::VersionMismatch,
        // 4.00 bad parameters, 4.01/4.03 not permitted, 4.09 unusable object list — all
        // faults in what we sent, so resending it unchanged cannot help.
        codes::BAD_REQUEST | codes::UNAUTHORIZED | codes::FORBIDDEN | codes::CONFLICT => {
            RegistrationOutcome::Rejected
        }
        _ => RegistrationOutcome::Retry,
    }
}

/// Classify an Update response code.
///
/// 4.04 means the server has forgotten this registration, which per Core §5.3.2 requires a
/// full re-register rather than another Update — reported as `Rejected` so the state machine
/// takes that path.
pub fn classify_update(code: Code) -> RegistrationOutcome {
    match code {
        codes::CHANGED => RegistrationOutcome::Accepted,
        codes::BAD_REQUEST | codes::NOT_FOUND => RegistrationOutcome::Rejected,
        _ => RegistrationOutcome::Retry,
    }
}

/// Classify a De-register response code.
///
/// 4.04 counts as accepted: the registration is gone, which is the goal.
pub fn classify_deregister(code: Code) -> RegistrationOutcome {
    match code {
        codes::DELETED | codes::NOT_FOUND => RegistrationOutcome::Accepted,
        codes::BAD_REQUEST => RegistrationOutcome::Rejected,
        _ => RegistrationOutcome::Retry,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_encoding_round_trips() {
        for code in [
            codes::CREATED,
            codes::DELETED,
            codes::CHANGED,
            codes::CONTENT,
            codes::CONTINUE,
            codes::BAD_REQUEST,
            codes::UNAUTHORIZED,
            codes::FORBIDDEN,
            codes::NOT_FOUND,
            codes::METHOD_NOT_ALLOWED,
            codes::NOT_ACCEPTABLE,
            codes::ENTITY_INCOMPLETE,
            codes::CONFLICT,
            codes::PRECONDITION_FAILED,
            codes::ENTITY_TOO_LARGE,
            codes::UNSUPPORTED_FORMAT,
            codes::INTERNAL_ERROR,
            codes::NOT_IMPLEMENTED,
            codes::SERVICE_UNAVAILABLE,
        ] {
            assert_eq!(
                Code::from_u8(code.as_u8()),
                code,
                "{code:?} did not round trip"
            );
        }
    }

    /// Spot-check against RFC 7252's encoding so the shift is not merely self-consistent.
    #[test]
    fn encoding_matches_rfc_7252() {
        assert_eq!(codes::CREATED.as_u8(), 65, "2.01 = 0b010_00001");
        assert_eq!(codes::CONTENT.as_u8(), 69, "2.05");
        assert_eq!(codes::CONTINUE.as_u8(), 95, "2.31");
        assert_eq!(codes::BAD_REQUEST.as_u8(), 128, "4.00");
        assert_eq!(codes::NOT_FOUND.as_u8(), 132, "4.04");
        assert_eq!(codes::UNSUPPORTED_FORMAT.as_u8(), 143, "4.15");
        assert_eq!(codes::INTERNAL_ERROR.as_u8(), 160, "5.00");
    }

    #[test]
    fn classes_are_reported() {
        assert!(codes::CONTENT.is_success());
        assert!(!codes::CONTENT.is_client_error());
        assert!(codes::NOT_FOUND.is_client_error());
        assert!(codes::INTERNAL_ERROR.is_server_error());
    }

    /// Success is not uniformly 2.04 — table 6.7.-3.
    #[test]
    fn success_codes_differ_per_operation() {
        assert_eq!(success_for(Operation::Read), codes::CONTENT);
        assert_eq!(success_for(Operation::Discover), codes::CONTENT);
        assert_eq!(success_for(Operation::Create), codes::CREATED);
        assert_eq!(success_for(Operation::Delete), codes::DELETED);
        assert_eq!(success_for(Operation::Write), codes::CHANGED);
        assert_eq!(success_for(Operation::Execute), codes::CHANGED);
        assert_eq!(success_for(Operation::WriteAttributes), codes::CHANGED);
    }

    #[test]
    fn unauthorized_and_not_allowed_are_different_codes() {
        // The distinction the Transport tables draw, and the reason `Error::Unauthorized`
        // exists as its own variant.
        assert_eq!(
            error_for(Operation::Read, Error::Unauthorized),
            codes::UNAUTHORIZED
        );
        assert_eq!(
            error_for(Operation::Read, Error::NotAllowed),
            codes::METHOD_NOT_ALLOWED
        );
    }

    #[test]
    fn format_errors_depend_on_direction() {
        // Reading: we cannot produce the requested format → 4.06.
        assert_eq!(
            error_for(Operation::Read, Error::UnsupportedFormat),
            codes::NOT_ACCEPTABLE
        );
        assert_eq!(
            error_for(Operation::Discover, Error::UnsupportedFormat),
            codes::NOT_ACCEPTABLE
        );
        // Writing: we cannot consume the supplied format → 4.15.
        assert_eq!(
            error_for(Operation::Write, Error::UnsupportedFormat),
            codes::UNSUPPORTED_FORMAT
        );
        assert_eq!(
            error_for(Operation::Create, Error::UnsupportedFormat),
            codes::UNSUPPORTED_FORMAT
        );
    }

    #[test]
    fn a_full_object_is_a_server_error_not_a_client_error() {
        let code = error_for(Operation::Create, Error::CapacityExceeded);
        assert_eq!(code, codes::INTERNAL_ERROR);
        assert!(
            code.is_server_error(),
            "our fault, not the server's request"
        );
    }

    #[test]
    fn every_error_variant_maps_to_a_defined_code() {
        for error in [
            Error::Malformed,
            Error::NotFound,
            Error::NotAllowed,
            Error::Unauthorized,
            Error::UnsupportedFormat,
            Error::BufferTooSmall,
            Error::CapacityExceeded,
            Error::TypeMismatch,
            Error::ResourceUnavailable,
            Error::Unimplemented,
        ] {
            let code = error_for(Operation::Write, error);
            assert!(
                code.is_client_error() || code.is_server_error(),
                "{error:?} produced {code:?}, which is not an error class"
            );
        }
    }

    #[test]
    fn register_responses_are_classified() {
        assert_eq!(
            classify_register(codes::CREATED),
            RegistrationOutcome::Accepted
        );
        assert_eq!(
            classify_register(codes::PRECONDITION_FAILED),
            RegistrationOutcome::VersionMismatch,
            "4.12 must not be retried — the versions cannot change"
        );
        for code in [
            codes::BAD_REQUEST,
            codes::UNAUTHORIZED,
            codes::FORBIDDEN,
            codes::CONFLICT,
        ] {
            assert_eq!(
                classify_register(code),
                RegistrationOutcome::Rejected,
                "{code:?}"
            );
        }
        assert_eq!(
            classify_register(codes::SERVICE_UNAVAILABLE),
            RegistrationOutcome::Retry,
            "5.xx may recover"
        );
    }

    #[test]
    fn update_not_found_means_re_register() {
        assert_eq!(
            classify_update(codes::CHANGED),
            RegistrationOutcome::Accepted
        );
        assert_eq!(
            classify_update(codes::NOT_FOUND),
            RegistrationOutcome::Rejected,
            "the server forgot us; Core §5.3.2 requires a full Register"
        );
        assert_eq!(
            classify_update(codes::INTERNAL_ERROR),
            RegistrationOutcome::Retry
        );
    }

    #[test]
    fn deregister_treats_not_found_as_success() {
        assert_eq!(
            classify_deregister(codes::DELETED),
            RegistrationOutcome::Accepted
        );
        assert_eq!(
            classify_deregister(codes::NOT_FOUND),
            RegistrationOutcome::Accepted,
            "already gone is the outcome we wanted"
        );
        assert_eq!(
            classify_deregister(codes::BAD_REQUEST),
            RegistrationOutcome::Rejected
        );
    }
}
