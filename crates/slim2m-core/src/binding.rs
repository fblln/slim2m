//! Current Transport Binding selection (Core §6.2.1.2).
//!
//! Selection is separate from transport I/O: an MCU or hosted runtime advertises which
//! bindings it can actually open, and the endpoint chooses only from that set.

use crate::register::Binding;
use crate::Error;

/// Compact set of supported transport bindings.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct BindingSet(u8);

impl BindingSet {
    /// Empty set.
    pub const EMPTY: Self = Self(0);
    /// UDP only, the mandatory server baseline and slim2m's hosted default.
    pub const UDP: Self = Self(1 << Binding::Udp.index());

    /// Parse a Binding/Supported Binding and Modes resource.
    ///
    /// `Q` is a mode modifier rather than a transport and is ignored here.
    pub fn parse(value: &str) -> Result<Self, Error> {
        let mut set = Self::EMPTY;
        for byte in value.bytes() {
            if byte == b'Q' {
                continue;
            }
            set.insert(Binding::from_byte(byte).ok_or(Error::Malformed)?);
        }
        if set.is_empty() {
            Err(Error::Malformed)
        } else {
            Ok(set)
        }
    }

    /// A set containing one binding.
    pub const fn one(binding: Binding) -> Self {
        Self(1 << binding.index())
    }

    /// Add a binding.
    pub fn insert(&mut self, binding: Binding) {
        self.0 |= 1 << binding.index();
    }

    /// Whether a binding is present.
    pub const fn contains(self, binding: Binding) -> bool {
        self.0 & (1 << binding.index()) != 0
    }

    /// Set intersection.
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Whether the set is empty.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// Select the transport for a future session.
///
/// Preferred Transport wins when usable. Otherwise a Non-IP APN prefers `N` and an IP
/// APN prefers `U`, then the client's fixed preference order chooses from the common set.
pub fn select(
    server: BindingSet,
    client: BindingSet,
    available: BindingSet,
    preferred: Option<Binding>,
    apn_pdn_type: Option<u8>,
) -> Result<Binding, Error> {
    let common = server.intersection(client).intersection(available);
    if let Some(preferred) = preferred {
        if common.contains(preferred) {
            return Ok(preferred);
        }
    }
    let apn = apn_pdn_type.map(|pdn| {
        if pdn == 0 {
            Binding::NonIp
        } else {
            Binding::Udp
        }
    });
    if let Some(apn) = apn {
        if common.contains(apn) {
            return Ok(apn);
        }
    }
    [
        Binding::Udp,
        Binding::Tcp,
        Binding::Mqtt,
        Binding::Http,
        Binding::Sms,
        Binding::NonIp,
    ]
    .into_iter()
    .find(|binding| common.contains(*binding))
    .ok_or(Error::ResourceUnavailable)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preferred_transport_wins_when_available() {
        let common = BindingSet::parse("UT").unwrap();
        assert_eq!(
            select(common, common, common, Some(Binding::Tcp), None),
            Ok(Binding::Tcp)
        );
        assert_eq!(
            select(common, common, BindingSet::UDP, Some(Binding::Tcp), None),
            Ok(Binding::Udp),
            "an unavailable preference is not fake support"
        );
    }

    #[test]
    fn missing_preference_selects_common_client_preference() {
        let server = BindingSet::parse("ST").unwrap();
        let client = BindingSet::parse("UTS").unwrap();
        assert_eq!(select(server, client, client, None, None), Ok(Binding::Tcp));
    }

    #[test]
    fn apn_pdn_type_wins_when_server_supports_it() {
        let common = BindingSet::parse("UN").unwrap();
        assert_eq!(
            select(common, common, common, None, Some(0)),
            Ok(Binding::NonIp)
        );
        assert_eq!(
            select(common, common, common, None, Some(1)),
            Ok(Binding::Udp)
        );
    }
}
