//! Safe, deliberately narrow DTLS client API backed by mbedTLS 4.2.0.
//!
//! The C release is vendored as its official checksum-pinned archive. Unsafe
//! FFI is confined to this dependency boundary; callers cannot construct or
//! alias an mbedTLS context.

use std::ffi::CString;
use std::ptr::NonNull;

const MAX_CID_LEN: usize = 32;

#[repr(C)]
struct RawClient {
    _private: [u8; 0],
}

unsafe extern "C" {
    fn slim2m_dtls_client_free(client: *mut RawClient);
    fn slim2m_dtls_connect_psk(
        output: *mut *mut RawClient,
        host: *const std::ffi::c_char,
        port: *const std::ffi::c_char,
        identity: *const u8,
        identity_len: usize,
        key: *const u8,
        key_len: usize,
        read_timeout_ms: u32,
        own_cid: *const u8,
        own_cid_len: usize,
        session: *const u8,
        session_len: usize,
    ) -> i32;
    fn slim2m_dtls_connect_x509(
        output: *mut *mut RawClient,
        host: *const std::ffi::c_char,
        port: *const std::ffi::c_char,
        server_name: *const std::ffi::c_char,
        client_chain: *const u8,
        client_chain_len: usize,
        private_key: *const u8,
        private_key_len: usize,
        trusted_ca: *const u8,
        trusted_ca_len: usize,
        read_timeout_ms: u32,
        own_cid: *const u8,
        own_cid_len: usize,
        session: *const u8,
        session_len: usize,
    ) -> i32;
    fn slim2m_dtls_read(client: *mut RawClient, buffer: *mut u8, capacity: usize) -> i32;
    fn slim2m_dtls_write(client: *mut RawClient, data: *const u8, length: usize) -> i32;
    fn slim2m_dtls_set_read_timeout(client: *mut RawClient, timeout_ms: u32);
    fn slim2m_dtls_ciphersuite(client: *const RawClient) -> i32;
    fn slim2m_dtls_peer_cid(
        client: *mut RawClient,
        enabled: *mut i32,
        buffer: *mut u8,
        length: *mut usize,
    ) -> i32;
    fn slim2m_dtls_rebind(
        client: *mut RawClient,
        host: *const std::ffi::c_char,
        port: *const std::ffi::c_char,
    ) -> i32;
    fn slim2m_dtls_save_session(
        client: *mut RawClient,
        buffer: *mut u8,
        capacity: usize,
        length: *mut usize,
    ) -> i32;
    fn slim2m_dtls_close_notify(client: *mut RawClient) -> i32;
    fn slim2m_dtls_renew(client: *mut RawClient) -> i32;
    fn slim2m_dtls_error_want_read() -> i32;
    fn slim2m_dtls_error_timeout() -> i32;
    fn slim2m_dtls_error_peer_closed() -> i32;
    fn slim2m_dtls_error_transport() -> i32;
}

/// An mbedTLS error code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error(i32);

impl Error {
    /// Raw negative mbedTLS or PSA status.
    pub fn code(self) -> i32 {
        self.0
    }

    /// Whether a blocking read reached its configured deadline.
    pub fn is_timeout(self) -> bool {
        self.0 == unsafe { slim2m_dtls_error_timeout() }
            || self.0 == unsafe { slim2m_dtls_error_want_read() }
    }

    /// Whether the authenticated peer sent `close_notify`.
    pub fn is_peer_closed(self) -> bool {
        self.0 == unsafe { slim2m_dtls_error_peer_closed() }
    }

    /// Whether opening or replacing the UDP socket failed.
    pub fn is_transport(self) -> bool {
        self.0 == unsafe { slim2m_dtls_error_transport() }
    }
}

/// CID state negotiated with the peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerCid {
    bytes: [u8; MAX_CID_LEN],
    len: u8,
}

impl PeerCid {
    /// The CID the peer requested for outgoing records.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

/// Parameters common to PSK and X.509 handshakes.
#[derive(Clone, Copy, Debug)]
pub struct ConnectOptions<'a> {
    /// Socket read deadline in milliseconds.
    pub read_timeout_ms: u32,
    /// CID the peer should place on records sent to this client.
    pub own_cid: Option<&'a [u8]>,
    /// Serialized session offered for an abbreviated handshake.
    pub saved_session: Option<&'a [u8]>,
}

impl Default for ConnectOptions<'_> {
    fn default() -> Self {
        Self {
            read_timeout_ms: 1000,
            own_cid: None,
            saved_session: None,
        }
    }
}

/// A connected DTLS 1.2 client.
pub struct Client {
    raw: NonNull<RawClient>,
}

// mbedTLS contexts are movable between threads but this API only permits
// exclusive access. The C library is configured with its platform threading
// support for process-global PSA state.
unsafe impl Send for Client {}

impl Client {
    /// Establish a DTLS 1.2 PSK connection.
    pub fn connect_psk(
        host: &str,
        port: u16,
        identity: &[u8],
        key: &[u8],
        options: ConnectOptions<'_>,
    ) -> Result<Self, Error> {
        let host = c_string(host)?;
        let port = c_string(&port.to_string())?;
        let cid = checked_cid(options.own_cid)?;
        let session = options.saved_session.unwrap_or_default();
        let mut raw = std::ptr::null_mut();
        let result = unsafe {
            slim2m_dtls_connect_psk(
                &mut raw,
                host.as_ptr(),
                port.as_ptr(),
                identity.as_ptr(),
                identity.len(),
                key.as_ptr(),
                key.len(),
                options.read_timeout_ms,
                cid.as_ptr(),
                cid.len(),
                session.as_ptr(),
                session.len(),
            )
        };
        from_connect_result(result, raw)
    }

    /// Establish a mutual-X.509 DTLS 1.2 connection.
    #[allow(clippy::too_many_arguments)]
    pub fn connect_x509(
        host: &str,
        port: u16,
        server_name: &str,
        client_chain: &[u8],
        private_key: &[u8],
        trusted_ca: &[u8],
        options: ConnectOptions<'_>,
    ) -> Result<Self, Error> {
        let host = c_string(host)?;
        let port = c_string(&port.to_string())?;
        let server_name = c_string(server_name)?;
        let cid = checked_cid(options.own_cid)?;
        let session = options.saved_session.unwrap_or_default();
        let mut raw = std::ptr::null_mut();
        let result = unsafe {
            slim2m_dtls_connect_x509(
                &mut raw,
                host.as_ptr(),
                port.as_ptr(),
                server_name.as_ptr(),
                client_chain.as_ptr(),
                client_chain.len(),
                private_key.as_ptr(),
                private_key.len(),
                trusted_ca.as_ptr(),
                trusted_ca.len(),
                options.read_timeout_ms,
                cid.as_ptr(),
                cid.len(),
                session.as_ptr(),
                session.len(),
            )
        };
        from_connect_result(result, raw)
    }

    /// Read one decrypted DTLS application datagram.
    pub fn read(&mut self, buffer: &mut [u8]) -> Result<usize, Error> {
        let result =
            unsafe { slim2m_dtls_read(self.raw.as_ptr(), buffer.as_mut_ptr(), buffer.len()) };
        result_to_len(result)
    }

    /// Write one DTLS application datagram.
    pub fn write(&mut self, data: &[u8]) -> Result<usize, Error> {
        let result = unsafe { slim2m_dtls_write(self.raw.as_ptr(), data.as_ptr(), data.len()) };
        result_to_len(result)
    }

    /// Change the blocking read deadline.
    pub fn set_read_timeout_ms(&mut self, timeout_ms: u32) {
        unsafe { slim2m_dtls_set_read_timeout(self.raw.as_ptr(), timeout_ms) };
    }

    /// Negotiated IANA ciphersuite identifier.
    pub fn ciphersuite(&self) -> Result<u16, Error> {
        let result = unsafe { slim2m_dtls_ciphersuite(self.raw.as_ptr()) };
        u16::try_from(result).map_err(|_| Error(result))
    }

    /// Return the peer-selected CID if RFC 9146 was negotiated.
    pub fn peer_cid(&mut self) -> Result<Option<PeerCid>, Error> {
        let mut bytes = [0u8; MAX_CID_LEN];
        let mut len = bytes.len();
        let mut enabled = 0;
        let result = unsafe {
            slim2m_dtls_peer_cid(
                self.raw.as_ptr(),
                &mut enabled,
                bytes.as_mut_ptr(),
                &mut len,
            )
        };
        if result != 0 {
            return Err(Error(result));
        }
        if enabled == 0 {
            return Ok(None);
        }
        let len = u8::try_from(len).map_err(|_| Error(-1))?;
        Ok(Some(PeerCid { bytes, len }))
    }

    /// Replace the UDP socket while retaining the authenticated DTLS context.
    ///
    /// With a negotiated CID this simulates a NAT rebinding without another
    /// handshake.
    pub fn rebind(&mut self, host: &str, port: u16) -> Result<(), Error> {
        let host = c_string(host)?;
        let port = c_string(&port.to_string())?;
        let result = unsafe { slim2m_dtls_rebind(self.raw.as_ptr(), host.as_ptr(), port.as_ptr()) };
        result_to_unit(result)
    }

    /// Serialize the current session into caller-owned storage.
    ///
    /// Session data contains traffic secrets. The caller must protect its
    /// confidentiality and integrity before persistent storage.
    pub fn save_session(&mut self, buffer: &mut [u8]) -> Result<usize, Error> {
        let mut len = 0;
        let result = unsafe {
            slim2m_dtls_save_session(
                self.raw.as_ptr(),
                buffer.as_mut_ptr(),
                buffer.len(),
                &mut len,
            )
        };
        if result == 0 {
            Ok(len)
        } else {
            Err(Error(result))
        }
    }

    /// Required caller-owned storage for [`Self::save_session`].
    pub fn session_size(&mut self) -> Result<usize, Error> {
        let mut len = 0;
        let result = unsafe {
            slim2m_dtls_save_session(self.raw.as_ptr(), std::ptr::null_mut(), 0, &mut len)
        };
        if len > 0 {
            Ok(len)
        } else if result == 0 {
            Ok(0)
        } else {
            Err(Error(result))
        }
    }

    /// Send an authenticated `close_notify` alert.
    pub fn close_notify(&mut self) -> Result<(), Error> {
        let result = unsafe { slim2m_dtls_close_notify(self.raw.as_ptr()) };
        result_to_unit(result)
    }

    /// Start a fresh handshake on the existing UDP association.
    pub fn renew(&mut self) -> Result<(), Error> {
        let result = unsafe { slim2m_dtls_renew(self.raw.as_ptr()) };
        result_to_unit(result)
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        unsafe { slim2m_dtls_client_free(self.raw.as_ptr()) };
    }
}

fn c_string(value: &str) -> Result<CString, Error> {
    CString::new(value).map_err(|_| Error(-1))
}

fn checked_cid(cid: Option<&[u8]>) -> Result<&[u8], Error> {
    let cid = cid.unwrap_or_default();
    if cid.len() > MAX_CID_LEN {
        Err(Error(-1))
    } else {
        Ok(cid)
    }
}

fn from_connect_result(result: i32, raw: *mut RawClient) -> Result<Client, Error> {
    if result != 0 {
        return Err(Error(result));
    }
    NonNull::new(raw).map(|raw| Client { raw }).ok_or(Error(-1))
}

fn result_to_len(result: i32) -> Result<usize, Error> {
    usize::try_from(result).map_err(|_| Error(result))
}

fn result_to_unit(result: i32) -> Result<(), Error> {
    if result == 0 {
        Ok(())
    } else {
        Err(Error(result))
    }
}
