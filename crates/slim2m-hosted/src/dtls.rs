//! DTLS 1.2 transports backed by the safe mbedTLS 4.2 boundary.

use std::net::ToSocketAddrs;
use std::time::Duration;

use slim2m_core::objects::{PskCredentials, MAX_PSK_IDENTITY_LEN};
use slim2m_core::Error;
use slim2m_mbedtls::{Client, ConnectOptions, Error as MbedError};

use crate::{Datagram, Secure};

/// TLS_PSK_WITH_AES_128_CCM_8's IANA identifier.
pub const TLS_PSK_WITH_AES_128_CCM_8: u16 = 0xC0A8;
/// TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8's IANA identifier.
pub const TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8: u16 = 0xC0AE;

/// DTLS lifecycle state, kept distinct from the LwM2M registration state.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DtlsSessionState {
    /// Handshake completed and application datagrams may flow.
    Established,
    /// The peer/session lifetime ended; renew the handshake without re-registering.
    Expired,
    /// A handshake was attempted but authentication or negotiation failed.
    HandshakeFailed,
    /// The underlying UDP path failed.
    TransportLost,
}

/// Error opening a DTLS session.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DtlsConnectError {
    /// Credential bounds or identity encoding were invalid.
    Credentials(Error),
    /// Socket creation or connection failed.
    Transport,
    /// DTLS authentication or negotiation failed.
    HandshakeFailed,
}

fn address_parts(server: impl ToSocketAddrs) -> Result<(String, u16), DtlsConnectError> {
    let address = server
        .to_socket_addrs()
        .map_err(|_| DtlsConnectError::Transport)?
        .next()
        .ok_or(DtlsConnectError::Transport)?;
    Ok((address.ip().to_string(), address.port()))
}

fn timeout_ms(timeout: Duration) -> u32 {
    timeout
        .max(Duration::from_millis(1))
        .as_millis()
        .min(u128::from(u32::MAX)) as u32
}

fn connect_error(error: MbedError) -> DtlsConnectError {
    if error.is_transport() {
        DtlsConnectError::Transport
    } else {
        DtlsConnectError::HandshakeFailed
    }
}

/// Connected DTLS 1.2 PSK datagram transport.
pub struct DtlsPskTransport {
    client: Client,
    host: String,
    port: u16,
    identity: [u8; MAX_PSK_IDENTITY_LEN],
    identity_len: u8,
    read_timeout: Duration,
    state: DtlsSessionState,
}

impl DtlsPskTransport {
    /// Connect and complete a DTLS 1.2 PSK handshake.
    pub fn connect(
        server: impl ToSocketAddrs,
        credentials: &PskCredentials,
        read_timeout: Duration,
    ) -> Result<Self, DtlsConnectError> {
        Self::connect_inner(server, credentials, read_timeout, None)
    }

    /// Connect with an RFC 9146 Connection ID offered to the server.
    ///
    /// `own_cid` is the identifier the server must place on encrypted records
    /// sent to this client. It may contain 1–32 arbitrary bytes.
    pub fn connect_with_cid(
        server: impl ToSocketAddrs,
        credentials: &PskCredentials,
        read_timeout: Duration,
        own_cid: &[u8],
    ) -> Result<Self, DtlsConnectError> {
        if own_cid.is_empty() || own_cid.len() > 32 {
            return Err(DtlsConnectError::Credentials(Error::Malformed));
        }
        Self::connect_inner(server, credentials, read_timeout, Some(own_cid))
    }

    fn connect_inner(
        server: impl ToSocketAddrs,
        credentials: &PskCredentials,
        read_timeout: Duration,
        own_cid: Option<&[u8]>,
    ) -> Result<Self, DtlsConnectError> {
        let (host, port) = address_parts(server)?;
        let client = Self::connect_client(
            &host,
            port,
            credentials.identity(),
            credentials.key(),
            read_timeout,
            own_cid,
            None,
        )?;
        let mut identity = [0; MAX_PSK_IDENTITY_LEN];
        identity[..credentials.identity().len()].copy_from_slice(credentials.identity());
        Ok(Self {
            client,
            host,
            port,
            identity,
            identity_len: credentials.identity().len() as u8,
            read_timeout,
            state: DtlsSessionState::Established,
        })
    }

    fn connect_client(
        host: &str,
        port: u16,
        identity: &[u8],
        key: &[u8],
        read_timeout: Duration,
        own_cid: Option<&[u8]>,
        session: Option<&[u8]>,
    ) -> Result<Client, DtlsConnectError> {
        let client = Client::connect_psk(
            host,
            port,
            identity,
            key,
            ConnectOptions {
                read_timeout_ms: timeout_ms(read_timeout),
                own_cid,
                saved_session: session,
            },
        )
        .map_err(connect_error)?;
        if client.ciphersuite().ok() != Some(TLS_PSK_WITH_AES_128_CCM_8) {
            return Err(DtlsConnectError::HandshakeFailed);
        }
        Ok(client)
    }

    /// Negotiated IANA ciphersuite identifier.
    pub fn negotiated_ciphersuite(&self) -> Result<u16, Error> {
        self.client
            .ciphersuite()
            .map_err(|_| Error::ResourceUnavailable)
    }

    /// Current DTLS lifecycle state.
    pub fn session_state(&self) -> DtlsSessionState {
        self.state
    }

    /// Peer-selected CID for outgoing records, if RFC 9146 was negotiated.
    pub fn negotiated_peer_cid(&mut self) -> Result<Option<Vec<u8>>, Error> {
        self.client
            .peer_cid()
            .map(|cid| cid.map(|cid| cid.as_bytes().to_vec()))
            .map_err(|_| Error::ResourceUnavailable)
    }

    /// Replace the UDP socket without performing another handshake.
    ///
    /// This changes the local source port. It succeeds at the DTLS layer only
    /// when the peer negotiated RFC 9146 and routes the association by CID.
    pub fn rebind(&mut self) -> Result<(), Error> {
        self.client
            .rebind(&self.host, self.port)
            .map_err(|_| Error::ResourceUnavailable)
    }

    /// Renew the handshake while retaining the LwM2M registration.
    pub fn renew(&mut self, read_timeout: Duration) -> Result<(), DtlsConnectError> {
        self.client.set_read_timeout_ms(timeout_ms(read_timeout));
        match self.client.renew() {
            Ok(()) => {
                self.read_timeout = read_timeout;
                self.state = DtlsSessionState::Established;
                Ok(())
            }
            Err(error) => {
                self.state = DtlsSessionState::HandshakeFailed;
                Err(connect_error(error))
            }
        }
    }

    fn classify_error(&mut self, error: MbedError) -> Error {
        self.state = if error.is_peer_closed() {
            DtlsSessionState::Expired
        } else {
            DtlsSessionState::TransportLost
        };
        Error::ResourceUnavailable
    }
}

impl Datagram for DtlsPskTransport {
    fn send(&mut self, data: &[u8]) -> Result<(), Error> {
        match self.client.write(data) {
            Ok(len) if len == data.len() => Ok(()),
            Ok(_) => Err(Error::ResourceUnavailable),
            Err(error) => Err(self.classify_error(error)),
        }
    }

    fn recv(&mut self, dest: &mut [u8]) -> Result<Option<usize>, Error> {
        match self.client.read(dest) {
            Ok(len) => Ok(Some(len)),
            Err(error) if error.is_timeout() => Ok(None),
            Err(error) => Err(self.classify_error(error)),
        }
    }

    fn set_read_timeout(&mut self, timeout: Duration) -> Result<(), Error> {
        self.read_timeout = timeout;
        self.client.set_read_timeout_ms(timeout_ms(timeout));
        Ok(())
    }

    fn recover_session(&mut self) -> Result<bool, Error> {
        if self.state != DtlsSessionState::Expired {
            return Ok(false);
        }
        self.renew(self.read_timeout)
            .map(|()| true)
            .map_err(|_| Error::ResourceUnavailable)
    }
}

impl Secure for DtlsPskTransport {
    fn peer_identity(&self) -> &[u8] {
        &self.identity[..usize::from(self.identity_len)]
    }
}

/// Connected mutual-X.509 DTLS 1.2 transport.
///
/// Server authentication is mandatory, including chain, validity period, and
/// reference-identifier verification. Only secp256r1 and the LwM2M certificate
/// ciphersuite are offered.
pub struct DtlsCertificateTransport {
    client: Client,
    server_name: Vec<u8>,
    read_timeout: Duration,
    state: DtlsSessionState,
}

impl DtlsCertificateTransport {
    /// Connect with an ECDSA client chain/private key and trusted CA chain.
    ///
    /// Certificates may be PEM or DER. The private key may be unencrypted PEM
    /// or DER PKCS#8/OneAsymmetricKey.
    pub fn connect(
        server: impl ToSocketAddrs,
        server_name: &str,
        client_chain: &[u8],
        private_key: &[u8],
        trusted_ca: &[u8],
        read_timeout: Duration,
    ) -> Result<Self, DtlsConnectError> {
        if server_name.is_empty()
            || server_name.as_bytes().contains(&0)
            || client_chain.is_empty()
            || private_key.is_empty()
            || trusted_ca.is_empty()
        {
            return Err(DtlsConnectError::Credentials(Error::Malformed));
        }
        let (host, port) = address_parts(server)?;
        let client = Self::connect_client(
            &host,
            port,
            server_name,
            client_chain,
            private_key,
            trusted_ca,
            read_timeout,
            None,
        )?;
        Ok(Self {
            client,
            server_name: server_name.as_bytes().to_vec(),
            read_timeout,
            state: DtlsSessionState::Established,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn connect_client(
        host: &str,
        port: u16,
        server_name: &str,
        client_chain: &[u8],
        private_key: &[u8],
        trusted_ca: &[u8],
        read_timeout: Duration,
        session: Option<&[u8]>,
    ) -> Result<Client, DtlsConnectError> {
        let client = Client::connect_x509(
            host,
            port,
            server_name,
            client_chain,
            private_key,
            trusted_ca,
            ConnectOptions {
                read_timeout_ms: timeout_ms(read_timeout),
                own_cid: None,
                saved_session: session,
            },
        )
        .map_err(connect_error)?;
        if client.ciphersuite().ok() != Some(TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8) {
            return Err(DtlsConnectError::HandshakeFailed);
        }
        Ok(client)
    }

    /// Negotiated IANA ciphersuite identifier.
    pub fn negotiated_ciphersuite(&self) -> Result<u16, Error> {
        self.client
            .ciphersuite()
            .map_err(|_| Error::ResourceUnavailable)
    }

    /// Current DTLS lifecycle state.
    pub fn session_state(&self) -> DtlsSessionState {
        self.state
    }

    /// Renew the handshake without changing the LwM2M registration.
    pub fn renew(&mut self, read_timeout: Duration) -> Result<(), DtlsConnectError> {
        self.client.set_read_timeout_ms(timeout_ms(read_timeout));
        match self.client.renew() {
            Ok(()) => {
                self.read_timeout = read_timeout;
                self.state = DtlsSessionState::Established;
                Ok(())
            }
            Err(error) => {
                self.state = DtlsSessionState::HandshakeFailed;
                Err(connect_error(error))
            }
        }
    }

    fn classify_error(&mut self, error: MbedError) -> Error {
        self.state = if error.is_peer_closed() {
            DtlsSessionState::Expired
        } else {
            DtlsSessionState::TransportLost
        };
        Error::ResourceUnavailable
    }
}

impl Datagram for DtlsCertificateTransport {
    fn send(&mut self, data: &[u8]) -> Result<(), Error> {
        match self.client.write(data) {
            Ok(len) if len == data.len() => Ok(()),
            Ok(_) => Err(Error::ResourceUnavailable),
            Err(error) => Err(self.classify_error(error)),
        }
    }

    fn recv(&mut self, dest: &mut [u8]) -> Result<Option<usize>, Error> {
        match self.client.read(dest) {
            Ok(len) => Ok(Some(len)),
            Err(error) if error.is_timeout() => Ok(None),
            Err(error) => Err(self.classify_error(error)),
        }
    }

    fn set_read_timeout(&mut self, timeout: Duration) -> Result<(), Error> {
        self.read_timeout = timeout;
        self.client.set_read_timeout_ms(timeout_ms(timeout));
        Ok(())
    }

    fn recover_session(&mut self) -> Result<bool, Error> {
        if self.state != DtlsSessionState::Expired {
            return Ok(false);
        }
        self.renew(self.read_timeout)
            .map(|()| true)
            .map_err(|_| Error::ResourceUnavailable)
    }
}

impl Secure for DtlsCertificateTransport {
    fn peer_identity(&self) -> &[u8] {
        &self.server_name
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn required_suite_identifiers_match_the_iana_assignments() {
        assert_eq!(TLS_PSK_WITH_AES_128_CCM_8, 0xC0A8);
        assert_eq!(TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8, 0xC0AE);
    }

    #[test]
    fn handshake_failure_is_distinct_from_transport_loss() {
        assert_ne!(
            DtlsSessionState::HandshakeFailed,
            DtlsSessionState::TransportLost
        );
    }

    #[test]
    fn resolved_addresses_are_rendered_without_ipv6_socket_brackets() {
        let (host, port) = address_parts("[::1]:5684").unwrap();
        assert_eq!(host, "::1");
        assert_eq!(port, 5684);
    }
}
