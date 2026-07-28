//! The standard objects a client cannot register without: `/0` Security, `/1` Server and
//! `/3` Device (Core 1.2.2 Appendix E).
//!
//! Core modules rather than a separate crate: these are pure data model, `no_std`, and the
//! MCU port needs them exactly as much as the Pi does (`ARCHITECTURE.md` §2.3). Behind the
//! `objects` feature so the minimal build stays minimal.
//!
//! # Scope at M3.5
//!
//! The first-flight subset (`task-085`): enough for a server to see a sane client over
//! NoSec. Full conformance for each object is M9 (`task-066`, `task-067`, `task-069`) —
//! notably the writable resources, `/1/x/8` Registration Update Trigger driving an actual
//! Update, and `/3`'s Error Code as a genuinely multiple-instance resource.
//!
//! Values are borrowed rather than allocated, so an implementation
//! costs no RAM beyond its own fields.

use crate::model::{Access, DataType, Object, ObjectVersion, ResourceDef, ResourceValue};
use crate::{Error, Path, Storage};

/// Maximum PSK identity length required by RFC 7925.
pub const MAX_PSK_IDENTITY_LEN: usize = 128;
/// Maximum PSK key length required by RFC 7925.
pub const MAX_PSK_KEY_LEN: usize = 64;
/// Maximum persisted LwM2M Server URI length in a factory account.
pub const MAX_SERVER_URI_LEN: usize = 255;

/// Fixed-capacity PSK credentials suitable for persistent provisioning.
#[derive(Clone, Copy)]
pub struct PskCredentials {
    identity: [u8; MAX_PSK_IDENTITY_LEN],
    identity_len: u8,
    key: [u8; MAX_PSK_KEY_LEN],
    key_len: u8,
}

impl PskCredentials {
    const EMPTY: PskCredentials = PskCredentials {
        identity: [0; MAX_PSK_IDENTITY_LEN],
        identity_len: 0,
        key: [0; MAX_PSK_KEY_LEN],
        key_len: 0,
    };

    /// Copy bounded credentials into fixed storage.
    pub fn new(identity: &[u8], key: &[u8]) -> Result<Self, Error> {
        if identity.len() > MAX_PSK_IDENTITY_LEN || key.len() > MAX_PSK_KEY_LEN {
            return Err(Error::CapacityExceeded);
        }
        let mut out = Self {
            identity: [0; MAX_PSK_IDENTITY_LEN],
            identity_len: identity.len() as u8,
            key: [0; MAX_PSK_KEY_LEN],
            key_len: key.len() as u8,
        };
        out.identity[..identity.len()].copy_from_slice(identity);
        out.key[..key.len()].copy_from_slice(key);
        Ok(out)
    }

    /// PSK identity.
    pub fn identity(&self) -> &[u8] {
        &self.identity[..self.identity_len as usize]
    }

    /// Secret PSK bytes.
    pub fn key(&self) -> &[u8] {
        &self.key[..self.key_len as usize]
    }

    /// Persist a length-delimited credential record.
    pub fn store(&self, storage: &mut impl Storage, record: u16) -> Result<(), Error> {
        let mut encoded = [0u8; 2 + MAX_PSK_IDENTITY_LEN + MAX_PSK_KEY_LEN];
        encoded[0] = self.identity_len;
        encoded[1] = self.key_len;
        let identity_end = 2 + self.identity().len();
        encoded[2..identity_end].copy_from_slice(self.identity());
        let end = identity_end + self.key().len();
        encoded[identity_end..end].copy_from_slice(self.key());
        storage.store(record, &encoded[..end])
    }

    /// Load and validate a persisted credential record.
    pub fn load(storage: &impl Storage, record: u16) -> Result<Self, Error> {
        let mut encoded = [0u8; 2 + MAX_PSK_IDENTITY_LEN + MAX_PSK_KEY_LEN];
        let len = storage.load(record, &mut encoded)?;
        if len < 2 {
            return Err(Error::Malformed);
        }
        let identity_len = encoded[0] as usize;
        let key_len = encoded[1] as usize;
        if identity_len > MAX_PSK_IDENTITY_LEN
            || key_len > MAX_PSK_KEY_LEN
            || 2 + identity_len + key_len != len
        {
            return Err(Error::Malformed);
        }
        Self::new(
            &encoded[2..2 + identity_len],
            &encoded[2 + identity_len..len],
        )
    }
}

/// Complete fixed-capacity factory-provisioned PSK Server Account.
///
/// The record owns its URI and credentials so a bootloader or application can load the
/// complete account through [`Storage`] before constructing `/0` and `/1`; no credential
/// or endpoint URI needs to be compiled into firmware.
pub struct FactoryPskAccount {
    uri: [u8; MAX_SERVER_URI_LEN],
    uri_len: u8,
    short_server_id: u16,
    lifetime_s: u32,
    credentials: PskCredentials,
}

impl FactoryPskAccount {
    /// Validate and copy one regular (non-Bootstrap) PSK account.
    pub fn new(
        uri: &str,
        short_server_id: u16,
        lifetime_s: u32,
        credentials: PskCredentials,
    ) -> Result<Self, Error> {
        if uri.is_empty() || uri.len() > MAX_SERVER_URI_LEN || !uri.starts_with("coaps://") {
            return Err(Error::Malformed);
        }
        if credentials.identity().is_empty() || credentials.key().is_empty() {
            return Err(Error::Malformed);
        }
        crate::access::ServerId::new(short_server_id)?;
        if lifetime_s == 0 {
            return Err(Error::Malformed);
        }
        let mut stored_uri = [0; MAX_SERVER_URI_LEN];
        stored_uri[..uri.len()].copy_from_slice(uri.as_bytes());
        Ok(Self {
            uri: stored_uri,
            uri_len: uri.len() as u8,
            short_server_id,
            lifetime_s,
            credentials,
        })
    }

    /// Persist the complete length-delimited account as one atomic Storage record.
    pub fn store(&self, storage: &mut impl Storage, record: u16) -> Result<(), Error> {
        let mut encoded = [0u8; 9 + MAX_SERVER_URI_LEN + MAX_PSK_IDENTITY_LEN + MAX_PSK_KEY_LEN];
        encoded[0] = self.uri_len;
        encoded[1] = self.credentials.identity_len;
        encoded[2] = self.credentials.key_len;
        encoded[3..5].copy_from_slice(&self.short_server_id.to_be_bytes());
        encoded[5..9].copy_from_slice(&self.lifetime_s.to_be_bytes());
        let uri_end = 9 + self.uri_len as usize;
        encoded[9..uri_end].copy_from_slice(self.uri().as_bytes());
        let identity_end = uri_end + self.credentials.identity().len();
        encoded[uri_end..identity_end].copy_from_slice(self.credentials.identity());
        let end = identity_end + self.credentials.key().len();
        encoded[identity_end..end].copy_from_slice(self.credentials.key());
        storage.store(record, &encoded[..end])
    }

    /// Load and validate one complete factory account.
    pub fn load(storage: &impl Storage, record: u16) -> Result<Self, Error> {
        let mut encoded = [0u8; 9 + MAX_SERVER_URI_LEN + MAX_PSK_IDENTITY_LEN + MAX_PSK_KEY_LEN];
        let len = storage.load(record, &mut encoded)?;
        if len < 9 {
            return Err(Error::Malformed);
        }
        let uri_len = encoded[0] as usize;
        let identity_len = encoded[1] as usize;
        let key_len = encoded[2] as usize;
        let end = 9usize
            .checked_add(uri_len)
            .and_then(|end| end.checked_add(identity_len))
            .and_then(|end| end.checked_add(key_len))
            .ok_or(Error::Malformed)?;
        if uri_len > MAX_SERVER_URI_LEN
            || identity_len > MAX_PSK_IDENTITY_LEN
            || key_len > MAX_PSK_KEY_LEN
            || end != len
        {
            return Err(Error::Malformed);
        }
        let short_server_id = u16::from_be_bytes([encoded[3], encoded[4]]);
        let lifetime_s = u32::from_be_bytes([encoded[5], encoded[6], encoded[7], encoded[8]]);
        let uri = core::str::from_utf8(&encoded[9..9 + uri_len]).map_err(|_| Error::Malformed)?;
        let identity_start = 9 + uri_len;
        let key_start = identity_start + identity_len;
        Self::new(
            uri,
            short_server_id,
            lifetime_s,
            PskCredentials::new(
                &encoded[identity_start..key_start],
                &encoded[key_start..end],
            )?,
        )
    }

    /// Persisted Server URI.
    pub fn uri(&self) -> &str {
        core::str::from_utf8(&self.uri[..self.uri_len as usize]).unwrap_or("")
    }

    /// Persisted Short Server ID.
    pub const fn short_server_id(&self) -> u16 {
        self.short_server_id
    }

    /// Persisted registration lifetime.
    pub const fn lifetime_s(&self) -> u32 {
        self.lifetime_s
    }

    /// Persisted PSK credentials for the DTLS session.
    pub const fn credentials(&self) -> &PskCredentials {
        &self.credentials
    }

    /// Borrow this account as Security Object `/0`.
    pub fn security(&self) -> Security<'_> {
        Security::psk(self.uri(), self.short_server_id, &self.credentials)
    }

    /// Materialize the matching Server Object `/1`.
    pub const fn server(&self) -> Server {
        Server::new(self.short_server_id, self.lifetime_s)
    }
}

/// Security mode values for `/0/x/2` (Core Appendix E.1).
pub mod security_mode {
    /// Pre-Shared Key.
    pub const PSK: i64 = 0;
    /// Raw Public Key.
    pub const RPK: i64 = 1;
    /// Certificate.
    pub const CERTIFICATE: i64 = 2;
    /// NoSec — no transport security at all. Valid LwM2M, never a shipping default.
    pub const NO_SEC: i64 = 3;
}

/// `/0` LwM2M Security.
///
/// Credentials live here, which is why the object list in a Register payload must never
/// mention it (Core §6.2.1) — [`crate::endpoint`] excludes object 0 for that reason.
pub struct Security<'a> {
    /// `/0/0/0` — the server URI, e.g. `coap://localhost:5683`.
    pub uri: &'a str,
    /// `/0/0/1` — whether this account is the Bootstrap-Server's.
    pub bootstrap_server: bool,
    /// `/0/0/2` — one of [`security_mode`].
    pub mode: i64,
    /// `/0/0/10` — the Short Server ID this regular account is for.
    ///
    /// A Bootstrap-Server account has no Short Server ID, so this is `None` for that
    /// distinct account type.
    pub short_server_id: Option<u16>,
    credentials: Option<&'a PskCredentials>,
}

impl<'a> Security<'a> {
    /// A NoSec account for `uri`. Test and bring-up only — see `task-011`.
    pub const fn nosec(uri: &'a str, short_server_id: u16) -> Security<'a> {
        Security {
            uri,
            bootstrap_server: false,
            mode: security_mode::NO_SEC,
            short_server_id: Some(short_server_id),
            credentials: None,
        }
    }

    /// A PSK account backed by bounded credential storage.
    pub fn psk(
        uri: &'a str,
        short_server_id: u16,
        credentials: &'a PskCredentials,
    ) -> Security<'a> {
        Security {
            uri,
            bootstrap_server: false,
            mode: security_mode::PSK,
            short_server_id: Some(short_server_id),
            credentials: Some(credentials),
        }
    }

    /// A pre-provisioned Bootstrap-Server PSK account.
    ///
    /// Unlike a regular Security Object account, this has no Short Server ID and no
    /// matching Server Object instance.
    pub fn bootstrap_psk(uri: &'a str, credentials: &'a PskCredentials) -> Security<'a> {
        Security {
            uri,
            bootstrap_server: true,
            mode: security_mode::PSK,
            short_server_id: None,
            credentials: Some(credentials),
        }
    }

    /// Local credentials for creating the transport session.
    pub fn psk_credentials(&self) -> Option<&PskCredentials> {
        self.credentials.filter(|_| self.mode == security_mode::PSK)
    }
}

const SECURITY_RESOURCES: &[ResourceDef] = &[
    def(0, Access::RW, DataType::String),   // LwM2M Server URI
    def(1, Access::RW, DataType::Boolean),  // Bootstrap-Server
    def(2, Access::RW, DataType::Integer),  // Security Mode
    def(3, Access::RW, DataType::Opaque),   // Public Key or Identity
    def(4, Access::RW, DataType::Opaque),   // Server Public Key
    def(5, Access::RW, DataType::Opaque),   // Secret Key
    def(10, Access::RW, DataType::Integer), // Short Server ID
];

impl Object for Security<'_> {
    fn id(&self) -> u16 {
        0
    }

    fn instances(&self) -> &[u16] {
        &[0]
    }

    fn resources(&self) -> &[ResourceDef] {
        SECURITY_RESOURCES
    }

    fn read(&self, path: Path) -> Result<ResourceValue<'_>, Error> {
        match path.resource() {
            Some(0) => Ok(ResourceValue::Str(self.uri)),
            Some(1) => Ok(ResourceValue::Bool(self.bootstrap_server)),
            Some(2) => Ok(ResourceValue::Int(self.mode)),
            // "NoSec mode ⇒ resource 3 null" (Core Appendix E.1). An empty opaque value is
            // that null; returning a key that does not exist would be worse than useless.
            Some(3) if self.mode == security_mode::NO_SEC => Ok(ResourceValue::Opaque(&[])),
            Some(10) => self
                .short_server_id
                .map(|id| ResourceValue::Int(id as i64))
                .ok_or(Error::NotFound),
            // The key material is deliberately not readable. A regular server has no
            // business reading it, and there is nothing to read in NoSec anyway.
            Some(3..=5) => Err(Error::Unauthorized),
            _ => Err(Error::NotFound),
        }
    }
}

const SECURITY_URI: u8 = 1 << 0;
const SECURITY_BOOTSTRAP: u8 = 1 << 1;
const SECURITY_MODE: u8 = 1 << 2;
const SECURITY_IDENTITY: u8 = 1 << 3;
const SECURITY_SERVER_KEY: u8 = 1 << 4;
const SECURITY_SECRET: u8 = 1 << 5;
const SECURITY_MANDATORY: u8 = SECURITY_URI
    | SECURITY_BOOTSTRAP
    | SECURITY_MODE
    | SECURITY_IDENTITY
    | SECURITY_SERVER_KEY
    | SECURITY_SECRET;

/// A precise reason why staged Bootstrap Information is inconsistent.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum ProvisioningError {
    /// A mandatory resource was never supplied.
    MissingMandatoryResource {
        /// Object ID.
        object: u16,
        /// Object Instance ID.
        instance: u16,
        /// Missing Resource ID.
        resource: u16,
    },
    /// A Security Object URI is empty, malformed, or inappropriate for its mode.
    InvalidServerUri {
        /// Security Object Instance ID.
        instance: u16,
    },
    /// The configured security mode is not implemented by this account store.
    UnsupportedSecurityMode {
        /// Security Object Instance ID.
        instance: u16,
        /// Numeric Security Mode value.
        mode: i64,
    },
    /// A regular account has no valid Short Server ID, or a bootstrap account has one.
    InvalidShortServerId {
        /// Security Object Instance ID.
        instance: u16,
    },
    /// Two regular Security Object instances use the same Short Server ID.
    DuplicateShortServerId {
        /// Repeated Short Server ID.
        short_server_id: u16,
    },
    /// More than one Bootstrap-Server account exists.
    DuplicateBootstrapAccount,
    /// A PSK account has empty identity/key material or a non-null server key.
    InvalidPskMaterial {
        /// Security Object Instance ID.
        instance: u16,
    },
    /// A NoSec account contains key material.
    InvalidNoSecMaterial {
        /// Security Object Instance ID.
        instance: u16,
    },
    /// No complete regular Security/Server account pair remains.
    NoRegularServerAccount,
    /// A regular Security account has no matching Server Object instance.
    MissingServerObject {
        /// Unpaired Short Server ID.
        short_server_id: u16,
    },
    /// A Server Object instance has no matching regular Security account.
    MissingSecurityObject {
        /// Unpaired Short Server ID.
        short_server_id: u16,
    },
    /// Two Server Object instances use the same Short Server ID.
    DuplicateServerShortId {
        /// Repeated Short Server ID.
        short_server_id: u16,
    },
    /// A Server Object Binding resource is not a defined binding/mode token.
    InvalidBinding {
        /// Server Object Instance ID.
        instance: u16,
    },
}

#[derive(Clone, Copy)]
struct ProvisionedSecurityInstance {
    id: u16,
    uri: [u8; MAX_SERVER_URI_LEN],
    uri_len: u8,
    bootstrap_server: bool,
    mode: i64,
    credentials: PskCredentials,
    server_key_len: u8,
    short_server_id: Option<u16>,
    present: u8,
}

impl ProvisionedSecurityInstance {
    const EMPTY: Self = Self {
        id: 0,
        uri: [0; MAX_SERVER_URI_LEN],
        uri_len: 0,
        bootstrap_server: false,
        mode: security_mode::NO_SEC,
        credentials: PskCredentials::EMPTY,
        server_key_len: 0,
        short_server_id: None,
        present: 0,
    };

    fn uri(&self) -> &str {
        core::str::from_utf8(&self.uri[..self.uri_len as usize]).unwrap_or("")
    }

    fn missing_mandatory(&self) -> Option<u16> {
        [
            (SECURITY_URI, 0),
            (SECURITY_BOOTSTRAP, 1),
            (SECURITY_MODE, 2),
            (SECURITY_IDENTITY, 3),
            (SECURITY_SERVER_KEY, 4),
            (SECURITY_SECRET, 5),
        ]
        .into_iter()
        .find_map(|(flag, resource)| (self.present & flag == 0).then_some(resource))
    }
}

/// Fixed-capacity, mutable Security Object used by network Bootstrap.
///
/// The whole value is `Copy`, so an application can keep a caller-owned snapshot before
/// entering the Bootstrap phase and restore it if Bootstrap-Finish validation fails. This
/// avoids hiding a second credential store inside the core.
#[derive(Clone, Copy)]
pub struct ProvisionedSecurity<const N: usize> {
    instances: [ProvisionedSecurityInstance; N],
    ids: [u16; N],
    len: usize,
}

impl<const N: usize> ProvisionedSecurity<N> {
    /// Create an empty Security Object with capacity for `N` accounts.
    pub const fn new() -> Self {
        Self {
            instances: [ProvisionedSecurityInstance::EMPTY; N],
            ids: [0; N],
            len: 0,
        }
    }

    /// Insert one complete PSK account, suitable for factory provisioning.
    pub fn insert_psk(
        &mut self,
        instance: u16,
        uri: &str,
        bootstrap_server: bool,
        short_server_id: Option<u16>,
        credentials: PskCredentials,
    ) -> Result<(), Error> {
        if uri.is_empty() || uri.len() > MAX_SERVER_URI_LEN {
            return Err(Error::Malformed);
        }
        let created = if self.index(instance).is_none() {
            self.create(Some(instance))?;
            true
        } else {
            false
        };
        let result = (|| {
            let slot = self.slot_mut(instance).ok_or(Error::NotFound)?;
            slot.uri[..uri.len()].copy_from_slice(uri.as_bytes());
            slot.uri_len = uri.len() as u8;
            slot.bootstrap_server = bootstrap_server;
            slot.mode = security_mode::PSK;
            slot.credentials = credentials;
            slot.server_key_len = 0;
            slot.short_server_id = short_server_id;
            slot.present = SECURITY_MANDATORY;
            Ok(())
        })();
        if result.is_err() && created {
            let _ = self.remove(instance, false);
        }
        result
    }

    /// Validate all staged Security Object instances and their cross-instance uniqueness.
    pub fn validate(&self) -> Result<(), ProvisioningError> {
        let mut bootstrap_seen = false;
        for index in 0..self.len {
            let slot = &self.instances[index];
            if let Some(resource) = slot.missing_mandatory() {
                return Err(ProvisioningError::MissingMandatoryResource {
                    object: 0,
                    instance: slot.id,
                    resource,
                });
            }
            if slot.uri().is_empty()
                || (slot.mode == security_mode::PSK && !slot.uri().starts_with("coaps://"))
                || (slot.mode == security_mode::NO_SEC && !slot.uri().starts_with("coap://"))
            {
                return Err(ProvisioningError::InvalidServerUri { instance: slot.id });
            }
            match slot.mode {
                security_mode::PSK => {
                    if slot.credentials.identity().is_empty()
                        || slot.credentials.key().is_empty()
                        || slot.server_key_len != 0
                    {
                        return Err(ProvisioningError::InvalidPskMaterial { instance: slot.id });
                    }
                }
                security_mode::NO_SEC => {
                    if !slot.credentials.identity().is_empty()
                        || !slot.credentials.key().is_empty()
                        || slot.server_key_len != 0
                    {
                        return Err(ProvisioningError::InvalidNoSecMaterial { instance: slot.id });
                    }
                }
                mode => {
                    return Err(ProvisioningError::UnsupportedSecurityMode {
                        instance: slot.id,
                        mode,
                    });
                }
            }
            if slot.bootstrap_server {
                if slot.short_server_id.is_some() {
                    return Err(ProvisioningError::InvalidShortServerId { instance: slot.id });
                }
                if core::mem::replace(&mut bootstrap_seen, true) {
                    return Err(ProvisioningError::DuplicateBootstrapAccount);
                }
            } else {
                let short_server_id = slot
                    .short_server_id
                    .and_then(|id| crate::access::ServerId::new(id).ok())
                    .ok_or(ProvisioningError::InvalidShortServerId { instance: slot.id })?
                    .get();
                if self.instances[..index]
                    .iter()
                    .any(|other| other.short_server_id == Some(short_server_id))
                {
                    return Err(ProvisioningError::DuplicateShortServerId { short_server_id });
                }
            }
        }
        Ok(())
    }

    /// Whether a valid-looking Bootstrap-Server account is currently staged.
    pub fn has_bootstrap_account(&self) -> bool {
        self.instances[..self.len]
            .iter()
            .any(|instance| instance.bootstrap_server)
    }

    fn index(&self, instance: u16) -> Option<usize> {
        self.ids[..self.len].binary_search(&instance).ok()
    }

    fn slot_mut(&mut self, instance: u16) -> Option<&mut ProvisionedSecurityInstance> {
        let index = self.index(instance)?;
        self.instances.get_mut(index)
    }

    fn remove(&mut self, instance: u16, preserve_bootstrap: bool) -> Result<(), Error> {
        let index = self.index(instance).ok_or(Error::NotFound)?;
        if preserve_bootstrap && self.instances[index].bootstrap_server {
            return Ok(());
        }
        self.instances.copy_within(index + 1..self.len, index);
        self.ids.copy_within(index + 1..self.len, index);
        self.len -= 1;
        self.instances[self.len] = ProvisionedSecurityInstance::EMPTY;
        self.ids[self.len] = 0;
        Ok(())
    }

    /// Delete every regular account while preserving the Bootstrap-Server account.
    pub fn bootstrap_delete_all(&mut self) {
        let mut index = 0;
        while index < self.len {
            if self.instances[index].bootstrap_server {
                index += 1;
            } else {
                let id = self.instances[index].id;
                let _ = self.remove(id, true);
            }
        }
    }
}

impl<const N: usize> Default for ProvisionedSecurity<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Object for ProvisionedSecurity<N> {
    fn id(&self) -> u16 {
        0
    }

    fn version(&self) -> ObjectVersion {
        ObjectVersion::new(1, 2)
    }

    fn instances(&self) -> &[u16] {
        &self.ids[..self.len]
    }

    fn resources(&self) -> &[ResourceDef] {
        SECURITY_RESOURCES
    }

    fn validate_bootstrap(&self) -> Result<(), Error> {
        self.validate().map_err(|_| Error::Malformed)
    }

    fn bootstrap_snapshot(&self, out: &mut [u8]) -> Result<usize, Error> {
        let mut writer = SnapshotWriter::new(out);
        writer.u16(self.len as u16)?;
        for slot in &self.instances[..self.len] {
            writer.u16(slot.id)?;
            writer.bytes(slot.uri().as_bytes())?;
            writer.u8(slot.bootstrap_server as u8)?;
            writer.i64(slot.mode)?;
            writer.bytes(slot.credentials.identity())?;
            writer.u8(slot.server_key_len)?;
            writer.bytes(slot.credentials.key())?;
            writer.u8(slot.short_server_id.is_some() as u8)?;
            writer.u16(slot.short_server_id.unwrap_or(0))?;
            writer.u8(slot.present)?;
        }
        Ok(writer.len())
    }

    fn restore_bootstrap_snapshot(&mut self, snapshot: &[u8]) -> Result<(), Error> {
        let mut reader = SnapshotReader::new(snapshot);
        let len = reader.u16()? as usize;
        if len > N {
            return Err(Error::CapacityExceeded);
        }
        *self = Self::new();
        for _ in 0..len {
            let id = reader.u16()?;
            self.create(Some(id))?;
            let slot = self.slot_mut(id).ok_or(Error::Malformed)?;
            let uri = reader.bytes()?;
            if uri.len() > MAX_SERVER_URI_LEN {
                return Err(Error::CapacityExceeded);
            }
            slot.uri[..uri.len()].copy_from_slice(uri);
            slot.uri_len = uri.len() as u8;
            slot.bootstrap_server = reader.u8()? != 0;
            slot.mode = reader.i64()?;
            let identity = reader.bytes()?;
            if identity.len() > MAX_PSK_IDENTITY_LEN {
                return Err(Error::CapacityExceeded);
            }
            slot.credentials.identity[..identity.len()].copy_from_slice(identity);
            slot.credentials.identity_len = identity.len() as u8;
            slot.server_key_len = reader.u8()?;
            let key = reader.bytes()?;
            if key.len() > MAX_PSK_KEY_LEN {
                return Err(Error::CapacityExceeded);
            }
            slot.credentials.key[..key.len()].copy_from_slice(key);
            slot.credentials.key_len = key.len() as u8;
            let has_short_id = reader.u8()? != 0;
            let short_id = reader.u16()?;
            slot.short_server_id = has_short_id.then_some(short_id);
            slot.present = reader.u8()?;
        }
        reader.finish()
    }

    fn read(&self, path: Path) -> Result<ResourceValue<'_>, Error> {
        let slot = self
            .index(path.instance().ok_or(Error::NotFound)?)
            .and_then(|index| self.instances.get(index))
            .ok_or(Error::NotFound)?;
        match path.resource() {
            Some(0) if slot.present & SECURITY_URI != 0 => Ok(ResourceValue::Str(slot.uri())),
            Some(1) if slot.present & SECURITY_BOOTSTRAP != 0 => {
                Ok(ResourceValue::Bool(slot.bootstrap_server))
            }
            Some(2) if slot.present & SECURITY_MODE != 0 => Ok(ResourceValue::Int(slot.mode)),
            Some(3) if slot.present & SECURITY_IDENTITY != 0 => {
                Ok(ResourceValue::Opaque(slot.credentials.identity()))
            }
            Some(4) if slot.present & SECURITY_SERVER_KEY != 0 => Ok(ResourceValue::Opaque(&[])),
            Some(5) if slot.present & SECURITY_SECRET != 0 => Err(Error::Unauthorized),
            Some(10) => slot
                .short_server_id
                .map(|id| ResourceValue::Int(id as i64))
                .ok_or(Error::NotFound),
            _ => Err(Error::NotFound),
        }
    }

    fn write(&mut self, path: Path, value: ResourceValue<'_>) -> Result<(), Error> {
        let slot = self
            .slot_mut(path.instance().ok_or(Error::NotFound)?)
            .ok_or(Error::NotFound)?;
        match (path.resource(), value) {
            (Some(0), ResourceValue::Str(value))
                if !value.is_empty() && value.len() <= MAX_SERVER_URI_LEN =>
            {
                slot.uri = [0; MAX_SERVER_URI_LEN];
                slot.uri[..value.len()].copy_from_slice(value.as_bytes());
                slot.uri_len = value.len() as u8;
                slot.present |= SECURITY_URI;
            }
            (Some(1), ResourceValue::Bool(value)) => {
                slot.bootstrap_server = value;
                slot.present |= SECURITY_BOOTSTRAP;
            }
            (Some(2), ResourceValue::Int(value)) => {
                slot.mode = value;
                slot.present |= SECURITY_MODE;
            }
            (Some(3), ResourceValue::Opaque(value)) => {
                if value.len() > MAX_PSK_IDENTITY_LEN {
                    return Err(Error::CapacityExceeded);
                }
                slot.credentials.identity = [0; MAX_PSK_IDENTITY_LEN];
                slot.credentials.identity[..value.len()].copy_from_slice(value);
                slot.credentials.identity_len = value.len() as u8;
                slot.present |= SECURITY_IDENTITY;
            }
            (Some(4), ResourceValue::Opaque(value)) => {
                if !value.is_empty() {
                    return Err(Error::CapacityExceeded);
                }
                slot.server_key_len = 0;
                slot.present |= SECURITY_SERVER_KEY;
            }
            (Some(5), ResourceValue::Opaque(value)) => {
                if value.len() > MAX_PSK_KEY_LEN {
                    return Err(Error::CapacityExceeded);
                }
                slot.credentials.key = [0; MAX_PSK_KEY_LEN];
                slot.credentials.key[..value.len()].copy_from_slice(value);
                slot.credentials.key_len = value.len() as u8;
                slot.present |= SECURITY_SECRET;
            }
            (Some(10), ResourceValue::Int(value))
                if u16::try_from(value)
                    .ok()
                    .and_then(|id| crate::access::ServerId::new(id).ok())
                    .is_some() =>
            {
                slot.short_server_id = Some(value as u16);
            }
            (Some(0..=5 | 10), _) => return Err(Error::TypeMismatch),
            _ => return Err(Error::NotAllowed),
        }
        Ok(())
    }

    fn reset(&mut self, instance: u16) -> Result<(), Error> {
        let slot = self.slot_mut(instance).ok_or(Error::NotFound)?;
        *slot = ProvisionedSecurityInstance {
            id: instance,
            ..ProvisionedSecurityInstance::EMPTY
        };
        Ok(())
    }

    fn create(&mut self, requested: Option<u16>) -> Result<u16, Error> {
        if self.len == N {
            return Err(Error::CapacityExceeded);
        }
        let instance = requested
            .or_else(|| (0..u16::MAX).find(|candidate| self.index(*candidate).is_none()))
            .ok_or(Error::CapacityExceeded)?;
        if self.index(instance).is_some() {
            return Err(Error::Malformed);
        }
        let insertion = self.ids[..self.len]
            .binary_search(&instance)
            .unwrap_or_else(|index| index);
        self.ids.copy_within(insertion..self.len, insertion + 1);
        self.instances
            .copy_within(insertion..self.len, insertion + 1);
        self.ids[insertion] = instance;
        self.instances[insertion] = ProvisionedSecurityInstance {
            id: instance,
            ..ProvisionedSecurityInstance::EMPTY
        };
        self.len += 1;
        Ok(instance)
    }

    fn delete(&mut self, instance: u16) -> Result<(), Error> {
        self.remove(instance, true)
    }
}

/// `/1` LwM2M Server.
pub struct Server {
    /// `/1/0/0` — Short Server ID, matching the Security account.
    pub short_server_id: u16,
    /// `/1/0/1` — registration lifetime in seconds.
    pub lifetime_s: u32,
    /// `/1/0/6` — whether notifications are stored while offline.
    pub notification_storing: bool,
    /// `/1/0/7` — the binding, `U` for UDP.
    pub binding: &'static str,
    /// Set when `/1/0/8` Registration Update Trigger is executed.
    ///
    /// Polled and cleared by the application, which then feeds the endpoint an Update.
    /// The object cannot send one itself — it has no idea what a socket is, which is the
    /// entire point of the data model being separate from the transport.
    pub update_requested: bool,
    /// Set when `/1/0/9` Bootstrap-Request Trigger is executed.
    pub bootstrap_requested: bool,
}

impl Server {
    /// A server account with the usual defaults.
    pub const fn new(short_server_id: u16, lifetime_s: u32) -> Server {
        Server {
            short_server_id,
            lifetime_s,
            notification_storing: false,
            binding: "U",
            update_requested: false,
            bootstrap_requested: false,
        }
    }

    /// Take the pending Registration Update Trigger, if one fired.
    pub fn take_update_request(&mut self) -> bool {
        core::mem::take(&mut self.update_requested)
    }

    /// Take the pending network Bootstrap trigger, if one fired.
    pub fn take_bootstrap_request(&mut self) -> bool {
        core::mem::take(&mut self.bootstrap_requested)
    }
}

const SERVER_RESOURCES: &[ResourceDef] = &[
    def(0, Access::R, DataType::Integer),  // Short Server ID
    def(1, Access::RW, DataType::Integer), // Lifetime
    def(6, Access::RW, DataType::Boolean), // Notification Storing When Disabled or Offline
    def(7, Access::RW, DataType::String),  // Binding
    def(8, Access::E, DataType::Opaque),   // Registration Update Trigger
    def(9, Access::E, DataType::Opaque),   // Bootstrap-Request Trigger
];

impl Object for Server {
    fn id(&self) -> u16 {
        1
    }

    fn instances(&self) -> &[u16] {
        &[0]
    }

    fn resources(&self) -> &[ResourceDef] {
        SERVER_RESOURCES
    }

    fn read(&self, path: Path) -> Result<ResourceValue<'_>, Error> {
        match path.resource() {
            Some(0) => Ok(ResourceValue::Int(self.short_server_id as i64)),
            Some(1) => Ok(ResourceValue::Int(self.lifetime_s as i64)),
            Some(6) => Ok(ResourceValue::Bool(self.notification_storing)),
            Some(7) => Ok(ResourceValue::Str(self.binding)),
            _ => Err(Error::NotFound),
        }
    }

    fn write(&mut self, path: Path, value: ResourceValue<'_>) -> Result<(), Error> {
        match (path.resource(), value) {
            (Some(1), ResourceValue::Int(value)) if value > 0 && value <= u32::MAX as i64 => {
                self.lifetime_s = value as u32;
                Ok(())
            }
            (Some(6), ResourceValue::Bool(value)) => {
                self.notification_storing = value;
                Ok(())
            }
            (Some(7), ResourceValue::Str(value)) => {
                self.binding = match value {
                    "U" => "U",
                    "UQ" => "UQ",
                    "T" => "T",
                    "TQ" => "TQ",
                    "S" => "S",
                    "SQ" => "SQ",
                    "N" => "N",
                    "NQ" => "NQ",
                    "M" => "M",
                    "MQ" => "MQ",
                    "H" => "H",
                    "HQ" => "HQ",
                    _ => return Err(Error::Malformed),
                };
                Ok(())
            }
            (Some(1 | 6 | 7), _) => Err(Error::TypeMismatch),
            _ => Err(Error::NotAllowed),
        }
    }

    fn execute(&mut self, path: Path, _args: &[u8]) -> Result<(), Error> {
        match path.resource() {
            // Registration Update Trigger. Works without the SMS binding, which is why it
            // is here at M3.5 rather than waiting for it (Transport §6.6).
            Some(8) => {
                self.update_requested = true;
                Ok(())
            }
            Some(9) => {
                self.bootstrap_requested = true;
                Ok(())
            }
            _ => Err(Error::NotAllowed),
        }
    }
}

const SERVER_SHORT_ID: u8 = 1 << 0;
const SERVER_LIFETIME: u8 = 1 << 1;
const SERVER_STORING: u8 = 1 << 2;
const SERVER_BINDING: u8 = 1 << 3;
const SERVER_MANDATORY: u8 = SERVER_SHORT_ID | SERVER_LIFETIME | SERVER_STORING | SERVER_BINDING;

#[derive(Clone, Copy)]
struct ProvisionedServerInstance {
    id: u16,
    short_server_id: u16,
    lifetime_s: u32,
    notification_storing: bool,
    binding: [u8; 2],
    binding_len: u8,
    update_requested: bool,
    bootstrap_requested: bool,
    present: u8,
}

impl ProvisionedServerInstance {
    const EMPTY: Self = Self {
        id: 0,
        short_server_id: 0,
        lifetime_s: 0,
        notification_storing: true,
        binding: [0; 2],
        binding_len: 0,
        update_requested: false,
        bootstrap_requested: false,
        present: 0,
    };

    fn binding(&self) -> &str {
        core::str::from_utf8(&self.binding[..self.binding_len as usize]).unwrap_or("")
    }

    fn missing_mandatory(&self) -> Option<u16> {
        [
            (SERVER_SHORT_ID, 0),
            (SERVER_LIFETIME, 1),
            (SERVER_STORING, 6),
            (SERVER_BINDING, 7),
        ]
        .into_iter()
        .find_map(|(flag, resource)| (self.present & flag == 0).then_some(resource))
    }
}

/// Fixed-capacity, mutable Server Object used by network Bootstrap.
///
/// Like [`ProvisionedSecurity`], this value is `Copy` so rollback storage belongs to the
/// application and its RAM cost remains explicit.
#[derive(Clone, Copy)]
pub struct ProvisionedServer<const N: usize> {
    instances: [ProvisionedServerInstance; N],
    ids: [u16; N],
    len: usize,
}

impl<const N: usize> ProvisionedServer<N> {
    /// Create an empty Server Object with capacity for `N` regular server accounts.
    pub const fn new() -> Self {
        Self {
            instances: [ProvisionedServerInstance::EMPTY; N],
            ids: [0; N],
            len: 0,
        }
    }

    /// Insert one complete regular Server Object instance.
    pub fn insert(
        &mut self,
        instance: u16,
        short_server_id: u16,
        lifetime_s: u32,
        notification_storing: bool,
        binding: &str,
    ) -> Result<(), Error> {
        crate::access::ServerId::new(short_server_id)?;
        let encoded_binding = parse_server_binding(binding)?;
        let created = if self.index(instance).is_none() {
            self.create(Some(instance))?;
            true
        } else {
            false
        };
        let result = (|| {
            let slot = self.slot_mut(instance).ok_or(Error::NotFound)?;
            slot.short_server_id = short_server_id;
            slot.lifetime_s = lifetime_s;
            slot.notification_storing = notification_storing;
            slot.binding = encoded_binding.0;
            slot.binding_len = encoded_binding.1;
            slot.present = SERVER_MANDATORY;
            Ok(())
        })();
        if result.is_err() && created {
            let _ = self.delete(instance);
        }
        result
    }

    /// Validate mandatory resources, bindings, and Short Server ID uniqueness.
    pub fn validate(&self) -> Result<(), ProvisioningError> {
        for index in 0..self.len {
            let slot = &self.instances[index];
            if let Some(resource) = slot.missing_mandatory() {
                return Err(ProvisioningError::MissingMandatoryResource {
                    object: 1,
                    instance: slot.id,
                    resource,
                });
            }
            if crate::access::ServerId::new(slot.short_server_id).is_err() {
                return Err(ProvisioningError::InvalidShortServerId { instance: slot.id });
            }
            if parse_server_binding(slot.binding()).is_err() {
                return Err(ProvisioningError::InvalidBinding { instance: slot.id });
            }
            if self.instances[..index]
                .iter()
                .any(|other| other.short_server_id == slot.short_server_id)
            {
                return Err(ProvisioningError::DuplicateServerShortId {
                    short_server_id: slot.short_server_id,
                });
            }
        }
        Ok(())
    }

    fn index(&self, instance: u16) -> Option<usize> {
        self.ids[..self.len].binary_search(&instance).ok()
    }

    fn slot_mut(&mut self, instance: u16) -> Option<&mut ProvisionedServerInstance> {
        let index = self.index(instance)?;
        self.instances.get_mut(index)
    }
}

impl<const N: usize> Default for ProvisionedServer<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Object for ProvisionedServer<N> {
    fn id(&self) -> u16 {
        1
    }

    fn version(&self) -> ObjectVersion {
        ObjectVersion::new(1, 2)
    }

    fn instances(&self) -> &[u16] {
        &self.ids[..self.len]
    }

    fn resources(&self) -> &[ResourceDef] {
        SERVER_RESOURCES
    }

    fn validate_bootstrap(&self) -> Result<(), Error> {
        self.validate().map_err(|_| Error::Malformed)
    }

    fn bootstrap_snapshot(&self, out: &mut [u8]) -> Result<usize, Error> {
        let mut writer = SnapshotWriter::new(out);
        writer.u16(self.len as u16)?;
        for slot in &self.instances[..self.len] {
            writer.u16(slot.id)?;
            writer.u16(slot.short_server_id)?;
            writer.u32(slot.lifetime_s)?;
            writer.u8(slot.notification_storing as u8)?;
            writer.bytes(slot.binding().as_bytes())?;
            writer.u8(slot.update_requested as u8)?;
            writer.u8(slot.bootstrap_requested as u8)?;
            writer.u8(slot.present)?;
        }
        Ok(writer.len())
    }

    fn restore_bootstrap_snapshot(&mut self, snapshot: &[u8]) -> Result<(), Error> {
        let mut reader = SnapshotReader::new(snapshot);
        let len = reader.u16()? as usize;
        if len > N {
            return Err(Error::CapacityExceeded);
        }
        *self = Self::new();
        for _ in 0..len {
            let id = reader.u16()?;
            self.create(Some(id))?;
            let slot = self.slot_mut(id).ok_or(Error::Malformed)?;
            slot.short_server_id = reader.u16()?;
            slot.lifetime_s = reader.u32()?;
            slot.notification_storing = reader.u8()? != 0;
            let binding = reader.bytes()?;
            if binding.len() > 2 {
                return Err(Error::CapacityExceeded);
            }
            slot.binding[..binding.len()].copy_from_slice(binding);
            slot.binding_len = binding.len() as u8;
            slot.update_requested = reader.u8()? != 0;
            slot.bootstrap_requested = reader.u8()? != 0;
            slot.present = reader.u8()?;
        }
        reader.finish()
    }

    fn read(&self, path: Path) -> Result<ResourceValue<'_>, Error> {
        let slot = self
            .index(path.instance().ok_or(Error::NotFound)?)
            .and_then(|index| self.instances.get(index))
            .ok_or(Error::NotFound)?;
        match path.resource() {
            Some(0) if slot.present & SERVER_SHORT_ID != 0 => {
                Ok(ResourceValue::Int(slot.short_server_id as i64))
            }
            Some(1) if slot.present & SERVER_LIFETIME != 0 => {
                Ok(ResourceValue::Int(slot.lifetime_s as i64))
            }
            Some(6) if slot.present & SERVER_STORING != 0 => {
                Ok(ResourceValue::Bool(slot.notification_storing))
            }
            Some(7) if slot.present & SERVER_BINDING != 0 => Ok(ResourceValue::Str(slot.binding())),
            _ => Err(Error::NotFound),
        }
    }

    fn write(&mut self, path: Path, value: ResourceValue<'_>) -> Result<(), Error> {
        let slot = self
            .slot_mut(path.instance().ok_or(Error::NotFound)?)
            .ok_or(Error::NotFound)?;
        match (path.resource(), value) {
            (Some(0), ResourceValue::Int(value))
                if u16::try_from(value)
                    .ok()
                    .and_then(|id| crate::access::ServerId::new(id).ok())
                    .is_some() =>
            {
                slot.short_server_id = value as u16;
                slot.present |= SERVER_SHORT_ID;
            }
            (Some(1), ResourceValue::Int(value)) if (0..=u32::MAX as i64).contains(&value) => {
                slot.lifetime_s = value as u32;
                slot.present |= SERVER_LIFETIME;
            }
            (Some(6), ResourceValue::Bool(value)) => {
                slot.notification_storing = value;
                slot.present |= SERVER_STORING;
            }
            (Some(7), ResourceValue::Str(value)) => {
                let (binding, len) = parse_server_binding(value)?;
                slot.binding = binding;
                slot.binding_len = len;
                slot.present |= SERVER_BINDING;
            }
            (Some(0 | 1 | 6 | 7), _) => return Err(Error::TypeMismatch),
            _ => return Err(Error::NotAllowed),
        }
        Ok(())
    }

    fn reset(&mut self, instance: u16) -> Result<(), Error> {
        let slot = self.slot_mut(instance).ok_or(Error::NotFound)?;
        *slot = ProvisionedServerInstance {
            id: instance,
            ..ProvisionedServerInstance::EMPTY
        };
        Ok(())
    }

    fn execute(&mut self, path: Path, _args: &[u8]) -> Result<(), Error> {
        let slot = self
            .slot_mut(path.instance().ok_or(Error::NotFound)?)
            .ok_or(Error::NotFound)?;
        if path.resource() == Some(8) {
            slot.update_requested = true;
            Ok(())
        } else if path.resource() == Some(9) {
            slot.bootstrap_requested = true;
            Ok(())
        } else {
            Err(Error::NotAllowed)
        }
    }

    fn create(&mut self, requested: Option<u16>) -> Result<u16, Error> {
        if self.len == N {
            return Err(Error::CapacityExceeded);
        }
        let instance = requested
            .or_else(|| (0..u16::MAX).find(|candidate| self.index(*candidate).is_none()))
            .ok_or(Error::CapacityExceeded)?;
        if self.index(instance).is_some() {
            return Err(Error::Malformed);
        }
        let insertion = self.ids[..self.len]
            .binary_search(&instance)
            .unwrap_or_else(|index| index);
        self.ids.copy_within(insertion..self.len, insertion + 1);
        self.instances
            .copy_within(insertion..self.len, insertion + 1);
        self.ids[insertion] = instance;
        self.instances[insertion] = ProvisionedServerInstance {
            id: instance,
            ..ProvisionedServerInstance::EMPTY
        };
        self.len += 1;
        Ok(instance)
    }

    fn delete(&mut self, instance: u16) -> Result<(), Error> {
        let index = self.index(instance).ok_or(Error::NotFound)?;
        self.instances.copy_within(index + 1..self.len, index);
        self.ids.copy_within(index + 1..self.len, index);
        self.len -= 1;
        self.instances[self.len] = ProvisionedServerInstance::EMPTY;
        self.ids[self.len] = 0;
        Ok(())
    }
}

/// Validate the complete Security/Server account graph at Bootstrap-Finish.
pub fn validate_server_accounts<const S: usize, const R: usize>(
    security: &ProvisionedSecurity<S>,
    servers: &ProvisionedServer<R>,
) -> Result<(), ProvisioningError> {
    security.validate()?;
    servers.validate()?;
    let mut regular_accounts = 0usize;
    for security_instance in &security.instances[..security.len] {
        let Some(short_server_id) = security_instance.short_server_id else {
            continue;
        };
        regular_accounts += 1;
        if !servers.instances[..servers.len]
            .iter()
            .any(|server| server.short_server_id == short_server_id)
        {
            return Err(ProvisioningError::MissingServerObject { short_server_id });
        }
    }
    for server in &servers.instances[..servers.len] {
        if !security.instances[..security.len].iter().any(|account| {
            !account.bootstrap_server && account.short_server_id == Some(server.short_server_id)
        }) {
            return Err(ProvisioningError::MissingSecurityObject {
                short_server_id: server.short_server_id,
            });
        }
    }
    if regular_accounts == 0 {
        return Err(ProvisioningError::NoRegularServerAccount);
    }
    Ok(())
}

/// Explicit caller-owned rollback state for one network Bootstrap transaction.
///
/// The snapshot is stored in this value, not hidden in [`crate::endpoint::Endpoint`].
/// Consequently its RAM cost is visible in the application and credentials are never
/// copied into an implicit heap or global buffer.
pub struct BootstrapTransaction<const S: usize, const R: usize> {
    previous_security: ProvisionedSecurity<S>,
    previous_servers: ProvisionedServer<R>,
}

impl<const S: usize, const R: usize> BootstrapTransaction<S, R> {
    /// Snapshot the last accepted account graph before applying Bootstrap commands.
    pub const fn begin(security: &ProvisionedSecurity<S>, servers: &ProvisionedServer<R>) -> Self {
        Self {
            previous_security: *security,
            previous_servers: *servers,
        }
    }

    /// Validate the staged graph, restoring the snapshot if validation fails.
    pub fn finish(
        self,
        security: &mut ProvisionedSecurity<S>,
        servers: &mut ProvisionedServer<R>,
    ) -> Result<(), ProvisioningError> {
        if let Err(error) = validate_server_accounts(security, servers) {
            self.rollback(security, servers);
            return Err(error);
        }
        Ok(())
    }

    /// Restore the exact Security and Server objects that preceded Bootstrap.
    pub fn rollback(
        self,
        security: &mut ProvisionedSecurity<S>,
        servers: &mut ProvisionedServer<R>,
    ) {
        *security = self.previous_security;
        *servers = self.previous_servers;
    }
}

struct SnapshotWriter<'a> {
    out: &'a mut [u8],
    len: usize,
}

impl<'a> SnapshotWriter<'a> {
    fn new(out: &'a mut [u8]) -> Self {
        Self { out, len: 0 }
    }

    fn len(&self) -> usize {
        self.len
    }

    fn raw(&mut self, bytes: &[u8]) -> Result<(), Error> {
        let end = self
            .len
            .checked_add(bytes.len())
            .ok_or(Error::BufferTooSmall)?;
        let target = self
            .out
            .get_mut(self.len..end)
            .ok_or(Error::BufferTooSmall)?;
        target.copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }

    fn u8(&mut self, value: u8) -> Result<(), Error> {
        self.raw(&[value])
    }

    fn u16(&mut self, value: u16) -> Result<(), Error> {
        self.raw(&value.to_be_bytes())
    }

    fn u32(&mut self, value: u32) -> Result<(), Error> {
        self.raw(&value.to_be_bytes())
    }

    fn i64(&mut self, value: i64) -> Result<(), Error> {
        self.raw(&value.to_be_bytes())
    }

    fn bytes(&mut self, value: &[u8]) -> Result<(), Error> {
        self.u16(
            value
                .len()
                .try_into()
                .map_err(|_| Error::CapacityExceeded)?,
        )?;
        self.raw(value)
    }
}

struct SnapshotReader<'a> {
    input: &'a [u8],
    offset: usize,
}

impl<'a> SnapshotReader<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self { input, offset: 0 }
    }

    fn raw(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let end = self.offset.checked_add(len).ok_or(Error::Malformed)?;
        let value = self.input.get(self.offset..end).ok_or(Error::Malformed)?;
        self.offset = end;
        Ok(value)
    }

    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.raw(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, Error> {
        Ok(u16::from_be_bytes(
            self.raw(2)?.try_into().map_err(|_| Error::Malformed)?,
        ))
    }

    fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(
            self.raw(4)?.try_into().map_err(|_| Error::Malformed)?,
        ))
    }

    fn i64(&mut self) -> Result<i64, Error> {
        Ok(i64::from_be_bytes(
            self.raw(8)?.try_into().map_err(|_| Error::Malformed)?,
        ))
    }

    fn bytes(&mut self) -> Result<&'a [u8], Error> {
        let len = self.u16()? as usize;
        self.raw(len)
    }

    fn finish(self) -> Result<(), Error> {
        if self.offset == self.input.len() {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }
}

fn parse_server_binding(value: &str) -> Result<([u8; 2], u8), Error> {
    if !matches!(
        value,
        "U" | "UQ" | "T" | "TQ" | "S" | "SQ" | "N" | "NQ" | "M" | "MQ" | "H" | "HQ"
    ) {
        return Err(Error::Malformed);
    }
    let mut bytes = [0; 2];
    bytes[..value.len()].copy_from_slice(value.as_bytes());
    Ok((bytes, value.len() as u8))
}

/// Firmware Update `/5` state values.
#[cfg(feature = "fota")]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(i64)]
pub enum FirmwareState {
    /// No transfer or installation is active.
    Idle = 0,
    /// A Push or Pull transfer is in progress.
    Downloading = 1,
    /// A complete package is ready for installation.
    Downloaded = 2,
    /// The application is installing the package.
    Updating = 3,
}

/// Firmware Update Result `/5/0/5` values from Object version 1.2.
#[cfg(feature = "fota")]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(i64)]
pub enum FirmwareUpdateResult {
    /// No result yet, or a new operation has started.
    Initial = 0,
    /// The package was installed successfully.
    Success = 1,
    /// The package does not fit in firmware storage.
    NotEnoughFlash = 2,
    /// Working memory was exhausted during download.
    OutOfRam = 3,
    /// The download connection was lost.
    ConnectionLost = 4,
    /// Package integrity validation failed.
    IntegrityFailure = 5,
    /// The package type is unsupported.
    UnsupportedPackage = 6,
    /// Package URI syntax is invalid.
    InvalidUri = 7,
    /// Installation failed.
    UpdateFailed = 8,
    /// The Package URI scheme is unsupported.
    UnsupportedProtocol = 9,
    /// Cancel completed successfully.
    Cancelled = 10,
    /// Installation was deferred.
    Deferred = 11,
}

/// Source of bytes written to caller-owned firmware storage.
#[cfg(feature = "fota")]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FirmwareSource<'a> {
    /// Bytes arrived through Package `/5/0/0`.
    Push,
    /// Bytes are being fetched from Package URI `/5/0/1`.
    Pull(&'a str),
}

/// Application storage used by the allocation-free Firmware Update object.
///
/// Implementations normally erase a flash slot in [`FirmwareStorage::begin`], append
/// chunks at explicit offsets, and authenticate the completed image in
/// [`FirmwareStorage::finish`]. Failures are protocol result codes rather than generic
/// I/O errors so `/5/0/5` always explains the outcome.
#[cfg(feature = "fota")]
pub trait FirmwareStorage {
    /// Start or restart a transfer at byte zero.
    fn begin(&mut self, source: FirmwareSource<'_>) -> Result<(), FirmwareUpdateResult>;
    /// Persist one contiguous package chunk.
    fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), FirmwareUpdateResult>;
    /// Validate and commit the complete downloaded package.
    fn finish(&mut self) -> Result<(), FirmwareUpdateResult>;
    /// Remove any partial or complete staged package.
    fn cancel(&mut self);
}

/// Maximum Package URI length mandated by Firmware Update Object version 1.2.
#[cfg(feature = "fota")]
pub const MAX_FIRMWARE_URI_LEN: usize = 255;

/// Firmware Update Object `/5`, backed by application-owned package storage.
#[cfg(feature = "fota")]
pub struct FirmwareUpdate<'a> {
    storage: &'a mut dyn FirmwareStorage,
    uri: [u8; MAX_FIRMWARE_URI_LEN],
    uri_len: u8,
    state: FirmwareState,
    result: FirmwareUpdateResult,
    offset: u32,
    pull_active: bool,
    update_requested: bool,
}

#[cfg(feature = "fota")]
impl<'a> FirmwareUpdate<'a> {
    /// Create an Idle Push-and-Pull implementation.
    pub fn new(storage: &'a mut dyn FirmwareStorage) -> Self {
        Self {
            storage,
            uri: [0; MAX_FIRMWARE_URI_LEN],
            uri_len: 0,
            state: FirmwareState::Idle,
            result: FirmwareUpdateResult::Initial,
            offset: 0,
            pull_active: false,
            update_requested: false,
        }
    }

    /// Current state reported by `/5/0/3`.
    pub const fn state(&self) -> FirmwareState {
        self.state
    }

    /// Current result reported by `/5/0/5`.
    pub const fn result(&self) -> FirmwareUpdateResult {
        self.result
    }

    /// Package URI currently being downloaded, if Pull is active.
    pub fn package_uri(&self) -> Option<&str> {
        self.pull_active
            .then(|| core::str::from_utf8(&self.uri[..self.uri_len as usize]).unwrap_or(""))
    }

    /// Next byte offset expected from a Push or Pull downloader.
    pub const fn download_offset(&self) -> u32 {
        self.offset
    }

    /// Append a caller-downloaded Pull chunk.
    ///
    /// `more=false` commits and validates the package, entering Downloaded on success.
    pub fn pull_chunk(&mut self, bytes: &[u8], more: bool) -> Result<(), Error> {
        if self.state != FirmwareState::Downloading || !self.pull_active {
            return Err(Error::NotAllowed);
        }
        self.store_chunk(bytes, more)
    }

    /// Report an asynchronous download failure.
    pub fn download_failed(&mut self, result: FirmwareUpdateResult) -> Result<(), Error> {
        if self.state != FirmwareState::Downloading
            || !matches!(
                result,
                FirmwareUpdateResult::NotEnoughFlash
                    | FirmwareUpdateResult::OutOfRam
                    | FirmwareUpdateResult::ConnectionLost
                    | FirmwareUpdateResult::IntegrityFailure
                    | FirmwareUpdateResult::UnsupportedPackage
                    | FirmwareUpdateResult::InvalidUri
                    | FirmwareUpdateResult::UnsupportedProtocol
            )
        {
            return Err(Error::Malformed);
        }
        self.storage.cancel();
        self.transition(FirmwareState::Idle, result);
        Ok(())
    }

    /// Take the application's instruction to install the staged package.
    pub fn take_update_request(&mut self) -> bool {
        core::mem::take(&mut self.update_requested)
    }

    /// Finish an installation requested through `/5/0/2`.
    pub fn complete_update(&mut self, result: FirmwareUpdateResult) -> Result<(), Error> {
        if self.state != FirmwareState::Updating
            || !matches!(
                result,
                FirmwareUpdateResult::Success
                    | FirmwareUpdateResult::IntegrityFailure
                    | FirmwareUpdateResult::UnsupportedPackage
                    | FirmwareUpdateResult::UpdateFailed
            )
        {
            return Err(Error::Malformed);
        }
        self.transition(FirmwareState::Idle, result);
        Ok(())
    }

    /// Defer an update after the Update execute was accepted.
    pub fn defer_update(&mut self) -> Result<(), Error> {
        if self.state != FirmwareState::Updating {
            return Err(Error::NotAllowed);
        }
        self.update_requested = false;
        self.transition(FirmwareState::Downloaded, FirmwareUpdateResult::Deferred);
        Ok(())
    }

    fn begin_pull(&mut self, uri: &str) {
        self.result = FirmwareUpdateResult::Initial;
        self.uri_len = uri.len() as u8;
        self.uri[..uri.len()].copy_from_slice(uri.as_bytes());
        self.offset = 0;
        self.pull_active = true;
        match self.storage.begin(FirmwareSource::Pull(uri)) {
            Ok(()) => self.state = FirmwareState::Downloading,
            Err(result) => self.transition(FirmwareState::Idle, result),
        }
    }

    fn write_package(&mut self, bytes: &[u8]) -> Result<(), Error> {
        if bytes.is_empty() || bytes == [0] {
            self.reset_download();
            return Ok(());
        }
        if self.state != FirmwareState::Idle {
            return Err(Error::NotAllowed);
        }
        self.result = FirmwareUpdateResult::Initial;
        self.offset = 0;
        self.pull_active = false;
        if let Err(result) = self.storage.begin(FirmwareSource::Push) {
            self.transition(FirmwareState::Idle, result);
            return Ok(());
        }
        self.state = FirmwareState::Downloading;
        self.store_chunk(bytes, false)
    }

    fn store_chunk(&mut self, bytes: &[u8], more: bool) -> Result<(), Error> {
        let increment = u32::try_from(bytes.len()).map_err(|_| Error::CapacityExceeded)?;
        if let Err(result) = self.storage.write(self.offset, bytes) {
            self.storage.cancel();
            self.transition(FirmwareState::Idle, result);
            return Ok(());
        }
        self.offset = self
            .offset
            .checked_add(increment)
            .ok_or(Error::CapacityExceeded)?;
        if !more {
            match self.storage.finish() {
                Ok(()) => self.transition(FirmwareState::Downloaded, FirmwareUpdateResult::Initial),
                Err(result) => {
                    self.storage.cancel();
                    self.transition(FirmwareState::Idle, result);
                }
            }
        }
        Ok(())
    }

    fn reset_download(&mut self) {
        self.storage.cancel();
        self.uri_len = 0;
        self.offset = 0;
        self.pull_active = false;
        self.update_requested = false;
        self.transition(FirmwareState::Idle, FirmwareUpdateResult::Initial);
    }

    fn transition(&mut self, state: FirmwareState, result: FirmwareUpdateResult) {
        self.state = state;
        self.result = result;
        if state != FirmwareState::Updating {
            self.update_requested = false;
        }
    }
}

#[cfg(feature = "fota")]
const FIRMWARE_UPDATE_RESOURCES: &[ResourceDef] = &[
    def(0, Access::W, DataType::Opaque),
    def(1, Access::RW, DataType::String),
    def(2, Access::E, DataType::None),
    def(3, Access::R, DataType::Integer),
    def(5, Access::R, DataType::Integer),
    def_multiple(8, Access::R, DataType::Integer),
    def(9, Access::R, DataType::Integer),
    def(10, Access::E, DataType::None),
];

#[cfg(feature = "fota")]
impl Object for FirmwareUpdate<'_> {
    fn id(&self) -> u16 {
        5
    }

    fn version(&self) -> ObjectVersion {
        ObjectVersion::new(1, 2)
    }

    fn instances(&self) -> &[u16] {
        &[0]
    }

    fn resources(&self) -> &[ResourceDef] {
        FIRMWARE_UPDATE_RESOURCES
    }

    fn resource_instances(&self, path: Path) -> &[u16] {
        if path.resource() == Some(8) {
            &[0, 1]
        } else {
            &[]
        }
    }

    fn read(&self, path: Path) -> Result<ResourceValue<'_>, Error> {
        match (path.resource(), path.resource_instance()) {
            (Some(1), None) => Ok(ResourceValue::Str(
                core::str::from_utf8(&self.uri[..self.uri_len as usize]).unwrap_or(""),
            )),
            (Some(3), None) => Ok(ResourceValue::Int(self.state as i64)),
            (Some(5), None) => Ok(ResourceValue::Int(self.result as i64)),
            (Some(8), Some(0)) => Ok(ResourceValue::Int(0)),
            (Some(8), Some(1)) => Ok(ResourceValue::Int(1)),
            (Some(9), None) => Ok(ResourceValue::Int(2)),
            _ => Err(Error::NotFound),
        }
    }

    fn write(&mut self, path: Path, value: ResourceValue<'_>) -> Result<(), Error> {
        match (path.resource(), value) {
            (Some(0), ResourceValue::Opaque(bytes)) => self.write_package(bytes),
            (Some(1), ResourceValue::Str("")) => {
                self.reset_download();
                Ok(())
            }
            (Some(1), ResourceValue::Str(uri)) if self.state == FirmwareState::Idle => {
                match validate_firmware_uri(uri) {
                    Ok(()) => self.begin_pull(uri),
                    Err(result) => self.transition(FirmwareState::Idle, result),
                }
                Ok(())
            }
            (Some(0 | 1), _) => Err(Error::TypeMismatch),
            _ => Err(Error::NotAllowed),
        }
    }

    fn execute(&mut self, path: Path, _args: &[u8]) -> Result<(), Error> {
        match path.resource() {
            Some(2) if self.state == FirmwareState::Downloaded => {
                self.result = FirmwareUpdateResult::Initial;
                self.state = FirmwareState::Updating;
                self.update_requested = true;
                Ok(())
            }
            Some(10)
                if matches!(
                    self.state,
                    FirmwareState::Downloading | FirmwareState::Downloaded
                ) =>
            {
                self.storage.cancel();
                self.pull_active = false;
                self.offset = 0;
                self.transition(FirmwareState::Idle, FirmwareUpdateResult::Cancelled);
                Ok(())
            }
            Some(2 | 10) => Err(Error::NotAllowed),
            _ => Err(Error::NotFound),
        }
    }
}

#[cfg(feature = "fota")]
fn validate_firmware_uri(uri: &str) -> Result<(), FirmwareUpdateResult> {
    if uri.len() > MAX_FIRMWARE_URI_LEN
        || uri
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b' ')
    {
        return Err(FirmwareUpdateResult::InvalidUri);
    }
    let Some((scheme, rest)) = uri.split_once("://") else {
        return Err(FirmwareUpdateResult::InvalidUri);
    };
    if rest.is_empty() {
        return Err(FirmwareUpdateResult::InvalidUri);
    }
    match scheme {
        "coap" | "coaps" => Ok(()),
        _ => Err(FirmwareUpdateResult::UnsupportedProtocol),
    }
}

/// `/3` Device.
pub struct Device {
    /// `/3/0/0` — manufacturer.
    pub manufacturer: &'static str,
    /// `/3/0/1` — model number.
    pub model: &'static str,
    /// `/3/0/2` — serial number.
    pub serial: &'static str,
    /// `/3/0/3` — firmware version.
    pub firmware: &'static str,
    /// `/3/0/16` — supported binding and modes.
    pub binding: &'static str,
    /// Set when `/3/0/4` Reboot is executed. The application decides what a reboot means.
    pub reboot_requested: bool,
}

impl Device {
    /// A device description.
    pub const fn new(
        manufacturer: &'static str,
        model: &'static str,
        serial: &'static str,
    ) -> Device {
        Device {
            manufacturer,
            model,
            serial,
            firmware: env!("CARGO_PKG_VERSION"),
            binding: "U",
            reboot_requested: false,
        }
    }

    /// Take the pending Reboot request, if one fired.
    pub fn take_reboot_request(&mut self) -> bool {
        core::mem::take(&mut self.reboot_requested)
    }
}

const DEVICE_RESOURCES: &[ResourceDef] = &[
    def(0, Access::R, DataType::String),            // Manufacturer
    def(1, Access::R, DataType::String),            // Model Number
    def(2, Access::R, DataType::String),            // Serial Number
    def(3, Access::R, DataType::String),            // Firmware Version
    def(4, Access::E, DataType::Opaque),            // Reboot
    def_multiple(11, Access::R, DataType::Integer), // Error Code
    def(16, Access::R, DataType::String),           // Supported Binding and Modes
    def(17, Access::R, DataType::String),           // Device Type
];

impl Object for Device {
    fn id(&self) -> u16 {
        3
    }

    fn instances(&self) -> &[u16] {
        &[0]
    }

    fn resources(&self) -> &[ResourceDef] {
        DEVICE_RESOURCES
    }

    fn read(&self, path: Path) -> Result<ResourceValue<'_>, Error> {
        match path.resource() {
            Some(0) => Ok(ResourceValue::Str(self.manufacturer)),
            Some(1) => Ok(ResourceValue::Str(self.model)),
            Some(2) => Ok(ResourceValue::Str(self.serial)),
            Some(3) => Ok(ResourceValue::Str(self.firmware)),
            // A new Device starts with exactly Error Code instance 0 = "No error".
            Some(11)
                if path
                    .resource_instance()
                    .is_none_or(|instance| instance == 0) =>
            {
                Ok(ResourceValue::Int(0))
            }
            Some(16) => Ok(ResourceValue::Str(self.binding)),
            Some(17) => Ok(ResourceValue::Str("slim2m")),
            _ => Err(Error::NotFound),
        }
    }

    fn execute(&mut self, path: Path, _args: &[u8]) -> Result<(), Error> {
        match path.resource() {
            Some(4) => {
                self.reboot_requested = true;
                Ok(())
            }
            _ => Err(Error::NotAllowed),
        }
    }

    fn resource_instances(&self, path: Path) -> &[u16] {
        if path.resource() == Some(11) {
            &[0]
        } else {
            &[]
        }
    }
}

/// Platform values exposed by Connectivity Monitoring Object `/4`.
///
/// The host or MCU owns and refreshes these values. The core only borrows them, keeping
/// network-interface inspection out of the sans-I/O protocol layer.
pub trait ConnectivitySource {
    /// Current bearer from the Appendix E.5 enumeration.
    fn network_bearer(&self) -> i64;
    /// Resource-instance IDs of currently available bearers.
    fn available_bearer_instances(&self) -> &[u16];
    /// Bearer value for one resource instance.
    fn available_bearer(&self, instance: u16) -> Option<i64>;
    /// Current radio signal strength in dBm.
    fn radio_signal_strength_dbm(&self) -> i64;
    /// Resource-instance IDs of assigned IP addresses.
    fn ip_address_instances(&self) -> &[u16];
    /// Assigned textual IP address for one resource instance.
    fn ip_address(&self, instance: u16) -> Option<&str>;
}

/// `/4` Connectivity Monitoring backed by a platform [`ConnectivitySource`].
pub struct ConnectivityMonitoring<'a> {
    source: &'a dyn ConnectivitySource,
}

impl<'a> ConnectivityMonitoring<'a> {
    /// Borrow live connectivity values from `source`.
    pub const fn new(source: &'a dyn ConnectivitySource) -> Self {
        Self { source }
    }
}

const CONNECTIVITY_RESOURCES: &[ResourceDef] = &[
    def(0, Access::R, DataType::Integer),
    def_multiple(1, Access::R, DataType::Integer),
    def(2, Access::R, DataType::Integer),
    def_multiple(4, Access::R, DataType::String),
];

impl Object for ConnectivityMonitoring<'_> {
    fn id(&self) -> u16 {
        4
    }

    fn version(&self) -> ObjectVersion {
        ObjectVersion::new(1, 3)
    }

    fn instances(&self) -> &[u16] {
        &[0]
    }

    fn resources(&self) -> &[ResourceDef] {
        CONNECTIVITY_RESOURCES
    }

    fn read(&self, path: Path) -> Result<ResourceValue<'_>, Error> {
        match (path.resource(), path.resource_instance()) {
            (Some(0), None) => Ok(ResourceValue::Int(self.source.network_bearer())),
            (Some(1), Some(instance)) => self
                .source
                .available_bearer(instance)
                .map(ResourceValue::Int)
                .ok_or(Error::NotFound),
            (Some(2), None) => Ok(ResourceValue::Int(self.source.radio_signal_strength_dbm())),
            (Some(4), Some(instance)) => self
                .source
                .ip_address(instance)
                .map(ResourceValue::Str)
                .ok_or(Error::NotFound),
            _ => Err(Error::NotFound),
        }
    }

    fn resource_instances(&self, path: Path) -> &[u16] {
        match path.resource() {
            Some(1) => self.source.available_bearer_instances(),
            Some(4) => self.source.ip_address_instances(),
            _ => &[],
        }
    }
}

/// `/6` Location telemetry.
pub struct Location {
    /// WGS-84 latitude.
    pub latitude: f64,
    /// WGS-84 longitude.
    pub longitude: f64,
    /// Measurement time as Unix seconds.
    pub timestamp: i64,
}

impl Location {
    /// Construct the mandatory Location resources.
    pub const fn new(latitude: f64, longitude: f64, timestamp: i64) -> Self {
        Self {
            latitude,
            longitude,
            timestamp,
        }
    }
}

const LOCATION_RESOURCES: &[ResourceDef] = &[
    def(0, Access::R, DataType::Float),
    def(1, Access::R, DataType::Float),
    def(5, Access::R, DataType::Time),
];

impl Object for Location {
    fn id(&self) -> u16 {
        6
    }
    fn instances(&self) -> &[u16] {
        &[0]
    }
    fn resources(&self) -> &[ResourceDef] {
        LOCATION_RESOURCES
    }
    fn read(&self, path: Path) -> Result<ResourceValue<'_>, Error> {
        match path.resource() {
            Some(0) => Ok(ResourceValue::Float(self.latitude)),
            Some(1) => Ok(ResourceValue::Float(self.longitude)),
            Some(5) => Ok(ResourceValue::Time(self.timestamp)),
            _ => Err(Error::NotFound),
        }
    }
}

/// `/7` Connectivity Statistics with bounded scalar counters.
pub struct ConnectivityStatistics {
    /// Successfully transmitted SMS count.
    pub sms_tx: i64,
    /// Successfully received SMS count.
    pub sms_rx: i64,
    /// Transmitted IP data in kilobytes.
    pub tx_kb: i64,
    /// Received IP data in kilobytes.
    pub rx_kb: i64,
    /// Maximum IP message size in bytes.
    pub max_message_size: i64,
    /// Average IP message size in bytes.
    pub average_message_size: i64,
    /// Configured collection period in seconds; zero means unbounded.
    pub collection_period_s: u32,
    collecting: bool,
}

impl ConnectivityStatistics {
    /// Empty counters, not collecting until Start is executed.
    pub const fn new() -> Self {
        Self {
            sms_tx: 0,
            sms_rx: 0,
            tx_kb: 0,
            rx_kb: 0,
            max_message_size: 0,
            average_message_size: 0,
            collection_period_s: 0,
            collecting: false,
        }
    }

    /// Whether collection is currently active.
    pub const fn is_collecting(&self) -> bool {
        self.collecting
    }
}

impl Default for ConnectivityStatistics {
    fn default() -> Self {
        Self::new()
    }
}

const CONNECTIVITY_STATISTICS_RESOURCES: &[ResourceDef] = &[
    def(0, Access::R, DataType::Integer),
    def(1, Access::R, DataType::Integer),
    def(2, Access::R, DataType::Integer),
    def(3, Access::R, DataType::Integer),
    def(4, Access::R, DataType::Integer),
    def(5, Access::R, DataType::Integer),
    def(6, Access::E, DataType::None),
    def(7, Access::E, DataType::None),
    def(8, Access::RW, DataType::Integer),
];

impl Object for ConnectivityStatistics {
    fn id(&self) -> u16 {
        7
    }
    fn instances(&self) -> &[u16] {
        &[0]
    }
    fn resources(&self) -> &[ResourceDef] {
        CONNECTIVITY_STATISTICS_RESOURCES
    }
    fn read(&self, path: Path) -> Result<ResourceValue<'_>, Error> {
        let value = match path.resource() {
            Some(0) => self.sms_tx,
            Some(1) => self.sms_rx,
            Some(2) => self.tx_kb,
            Some(3) => self.rx_kb,
            Some(4) => self.max_message_size,
            Some(5) => self.average_message_size,
            Some(8) => self.collection_period_s as i64,
            _ => return Err(Error::NotFound),
        };
        Ok(ResourceValue::Int(value))
    }
    fn write(&mut self, path: Path, value: ResourceValue<'_>) -> Result<(), Error> {
        match (path.resource(), value) {
            (Some(8), ResourceValue::Int(value)) if value >= 0 && value <= u32::MAX as i64 => {
                self.collection_period_s = value as u32;
                Ok(())
            }
            (Some(8), _) => Err(Error::TypeMismatch),
            _ => Err(Error::NotAllowed),
        }
    }
    fn execute(&mut self, path: Path, _args: &[u8]) -> Result<(), Error> {
        match path.resource() {
            Some(6) => {
                self.sms_tx = 0;
                self.sms_rx = 0;
                self.tx_kb = 0;
                self.rx_kb = 0;
                self.max_message_size = 0;
                self.average_message_size = 0;
                self.collecting = true;
                Ok(())
            }
            Some(7) => {
                self.collecting = false;
                Ok(())
            }
            _ => Err(Error::NotAllowed),
        }
    }
}

/// Shorthand for a single-instance resource definition, so the tables above read as tables.
const fn def(id: u16, access: Access, ty: DataType) -> ResourceDef {
    ResourceDef {
        id,
        access,
        multiple: false,
        ty,
    }
}

const fn def_multiple(id: u16, access: Access, ty: DataType) -> ResourceDef {
    ResourceDef {
        id,
        access,
        multiple: true,
        ty,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MemoryStorage {
        bytes: [u8; 9 + MAX_SERVER_URI_LEN + MAX_PSK_IDENTITY_LEN + MAX_PSK_KEY_LEN],
        len: usize,
    }

    #[cfg(feature = "fota")]
    struct TestFirmwareStorage {
        bytes: [u8; 64],
        len: usize,
        cancelled: usize,
        fail_finish: Option<FirmwareUpdateResult>,
    }

    #[cfg(feature = "fota")]
    impl TestFirmwareStorage {
        const fn new() -> Self {
            Self {
                bytes: [0; 64],
                len: 0,
                cancelled: 0,
                fail_finish: None,
            }
        }
    }

    #[cfg(feature = "fota")]
    impl FirmwareStorage for TestFirmwareStorage {
        fn begin(&mut self, _source: FirmwareSource<'_>) -> Result<(), FirmwareUpdateResult> {
            self.len = 0;
            Ok(())
        }

        fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), FirmwareUpdateResult> {
            let offset =
                usize::try_from(offset).map_err(|_| FirmwareUpdateResult::NotEnoughFlash)?;
            let end = offset
                .checked_add(bytes.len())
                .filter(|end| *end <= self.bytes.len())
                .ok_or(FirmwareUpdateResult::NotEnoughFlash)?;
            self.bytes[offset..end].copy_from_slice(bytes);
            self.len = end;
            Ok(())
        }

        fn finish(&mut self) -> Result<(), FirmwareUpdateResult> {
            self.fail_finish.take().map_or(Ok(()), Err)
        }

        fn cancel(&mut self) {
            self.cancelled += 1;
            self.len = 0;
        }
    }

    impl Storage for MemoryStorage {
        fn load(&self, _key: u16, dest: &mut [u8]) -> Result<usize, Error> {
            if dest.len() < self.len {
                return Err(Error::BufferTooSmall);
            }
            dest[..self.len].copy_from_slice(&self.bytes[..self.len]);
            Ok(self.len)
        }

        fn store(&mut self, _key: u16, src: &[u8]) -> Result<(), Error> {
            if src.len() > self.bytes.len() {
                return Err(Error::BufferTooSmall);
            }
            self.bytes[..src.len()].copy_from_slice(src);
            self.len = src.len();
            Ok(())
        }
    }

    fn p(s: &str) -> Path {
        Path::parse(s).unwrap()
    }

    struct TestConnectivity;

    impl ConnectivitySource for TestConnectivity {
        fn network_bearer(&self) -> i64 {
            41
        }
        fn available_bearer_instances(&self) -> &[u16] {
            &[0, 1]
        }
        fn available_bearer(&self, instance: u16) -> Option<i64> {
            [41, 21].get(instance as usize).copied()
        }
        fn radio_signal_strength_dbm(&self) -> i64 {
            -55
        }
        fn ip_address_instances(&self) -> &[u16] {
            &[0]
        }
        fn ip_address(&self, instance: u16) -> Option<&str> {
            (instance == 0).then_some("192.0.2.10")
        }
    }

    #[test]
    fn device_reports_the_resources_a_server_expects() {
        let device = Device::new("slim2m", "pi-0", "0001");
        assert_eq!(device.id(), 3);
        assert_eq!(device.instances(), &[0]);
        assert!(matches!(
            device.read(p("/3/0/0")),
            Ok(ResourceValue::Str("slim2m"))
        ));
        assert!(matches!(
            device.read(p("/3/0/2")),
            Ok(ResourceValue::Str("0001"))
        ));
        assert!(matches!(
            device.read(p("/3/0/11")),
            Ok(ResourceValue::Int(0))
        ));
        assert!(matches!(
            device.read(p("/3/0/16")),
            Ok(ResourceValue::Str("U"))
        ));
        assert_eq!(device.read(p("/3/0/99")), Err(Error::NotFound));
    }

    #[test]
    fn device_mandatory_resources_include_multiple_error_code_instance_zero() {
        let device = Device::new("slim2m", "pi-0", "0001");
        let mandatory = [4, 11, 16];
        for id in mandatory {
            assert!(
                device.resources().iter().any(|resource| resource.id == id),
                "mandatory Device resource {id} is absent"
            );
        }
        let error = device
            .resources()
            .iter()
            .find(|resource| resource.id == 11)
            .unwrap();
        assert!(error.multiple);
        assert_eq!(device.resource_instances(p("/3/0/11")), &[0]);
        assert_eq!(device.read(p("/3/0/11/0")), Ok(ResourceValue::Int(0)));
        assert_eq!(device.read(p("/3/0/11/1")), Err(Error::NotFound));
    }

    #[test]
    fn reboot_is_recorded_for_the_application_rather_than_performed() {
        let mut device = Device::new("slim2m", "pi-0", "0001");
        assert!(!device.take_reboot_request());
        device.execute(p("/3/0/4"), b"").unwrap();
        assert!(device.take_reboot_request());
        assert!(!device.take_reboot_request(), "taking it clears it");
        // A read-only resource is not executable.
        assert_eq!(device.execute(p("/3/0/0"), b""), Err(Error::NotAllowed));
    }

    #[test]
    fn the_server_object_carries_the_lifetime_the_registration_uses() {
        let mut server = Server::new(1, 300);
        for id in [0, 1, 6, 7] {
            assert!(
                server.resources().iter().any(|resource| resource.id == id),
                "mandatory Server resource {id} is absent"
            );
        }
        assert!(matches!(
            server.read(p("/1/0/0")),
            Ok(ResourceValue::Int(1))
        ));
        assert!(matches!(
            server.read(p("/1/0/1")),
            Ok(ResourceValue::Int(300))
        ));
        assert!(matches!(
            server.read(p("/1/0/7")),
            Ok(ResourceValue::Str("U"))
        ));
        server.write(p("/1/0/1"), ResourceValue::Int(600)).unwrap();
        server
            .write(p("/1/0/6"), ResourceValue::Bool(true))
            .unwrap();
        assert_eq!(server.lifetime_s, 600);
        assert!(server.notification_storing);
    }

    /// `/1/x/8` is what a server presses in Leshan's UI to make a client check in.
    #[test]
    fn the_registration_update_trigger_is_recorded() {
        let mut server = Server::new(1, 300);
        assert!(!server.take_update_request());
        server.execute(p("/1/0/8"), b"").unwrap();
        assert!(server.take_update_request());
        assert!(!server.take_update_request());
    }

    /// Core Appendix E.1: in NoSec mode resource 3 is null. An empty opaque value is that
    /// null — and the real key material stays unreadable in every mode.
    #[test]
    fn nosec_leaves_the_identity_null_and_keys_unreadable() {
        let security = Security::nosec("coap://localhost:5683", 1);
        assert!(matches!(
            security.read(p("/0/0/2")),
            Ok(ResourceValue::Int(security_mode::NO_SEC))
        ));
        assert!(matches!(
            security.read(p("/0/0/3")),
            Ok(ResourceValue::Opaque(&[]))
        ));
        assert!(matches!(
            security.read(p("/0/0/1")),
            Ok(ResourceValue::Bool(false))
        ));
        assert_eq!(security.read(p("/0/0/4")), Err(Error::Unauthorized));
        assert_eq!(security.read(p("/0/0/5")), Err(Error::Unauthorized));
    }

    #[test]
    fn security_declares_every_mandatory_resource() {
        let security = Security::nosec("coap://localhost:5683", 1);
        for id in 0..=5 {
            assert!(
                security
                    .resources()
                    .iter()
                    .any(|resource| resource.id == id),
                "mandatory Security resource {id} is absent"
            );
        }
    }

    #[test]
    fn connectivity_monitoring_reads_live_platform_values_and_dimensions() {
        let source = TestConnectivity;
        let connectivity = ConnectivityMonitoring::new(&source);
        assert_eq!(connectivity.id(), 4);
        assert_eq!(connectivity.version(), ObjectVersion::new(1, 3));
        assert_eq!(connectivity.read(p("/4/0/0")), Ok(ResourceValue::Int(41)));
        assert_eq!(connectivity.read(p("/4/0/1/1")), Ok(ResourceValue::Int(21)));
        assert_eq!(connectivity.read(p("/4/0/2")), Ok(ResourceValue::Int(-55)));
        assert_eq!(
            connectivity.read(p("/4/0/4/0")),
            Ok(ResourceValue::Str("192.0.2.10"))
        );
        assert_eq!(connectivity.resource_instances(p("/4/0/1")), &[0, 1]);
        assert_eq!(connectivity.resource_instances(p("/4/0/4")), &[0]);
    }

    #[test]
    fn location_and_connectivity_statistics_are_readable_and_actionable() {
        let location = Location::new(45.0703, 7.6869, 1_700_000_000);
        assert_eq!(
            location.read(p("/6/0/0")),
            Ok(ResourceValue::Float(45.0703))
        );
        assert_eq!(location.read(p("/6/0/1")), Ok(ResourceValue::Float(7.6869)));
        assert_eq!(
            location.read(p("/6/0/5")),
            Ok(ResourceValue::Time(1_700_000_000))
        );

        let mut statistics = ConnectivityStatistics::new();
        statistics.tx_kb = 12;
        statistics.rx_kb = 34;
        assert_eq!(statistics.read(p("/7/0/2")), Ok(ResourceValue::Int(12)));
        assert_eq!(statistics.read(p("/7/0/3")), Ok(ResourceValue::Int(34)));
        statistics.execute(p("/7/0/6"), b"").unwrap();
        assert!(statistics.is_collecting());
        assert_eq!(statistics.tx_kb, 0);
        statistics.execute(p("/7/0/7"), b"").unwrap();
        assert!(!statistics.is_collecting());
    }

    #[cfg(feature = "fota")]
    #[test]
    fn firmware_push_and_pull_follow_download_install_and_success_transitions() {
        let mut storage = TestFirmwareStorage::new();
        {
            let mut firmware = FirmwareUpdate::new(&mut storage);
            firmware
                .write(p("/5/0/0"), ResourceValue::Opaque(b"push-image"))
                .unwrap();
            assert_eq!(firmware.state(), FirmwareState::Downloaded);
            assert_eq!(firmware.result(), FirmwareUpdateResult::Initial);
            firmware.execute(p("/5/0/2"), b"").unwrap();
            assert_eq!(firmware.state(), FirmwareState::Updating);
            assert!(firmware.take_update_request());
            firmware
                .complete_update(FirmwareUpdateResult::Success)
                .unwrap();
            assert_eq!(firmware.state(), FirmwareState::Idle);
            assert_eq!(firmware.result(), FirmwareUpdateResult::Success);

            firmware
                .write(
                    p("/5/0/1"),
                    ResourceValue::Str("coaps://firmware.example/image.bin"),
                )
                .unwrap();
            assert_eq!(firmware.state(), FirmwareState::Downloading);
            assert_eq!(
                firmware.package_uri(),
                Some("coaps://firmware.example/image.bin")
            );
            firmware.pull_chunk(b"pull-", true).unwrap();
            assert_eq!(firmware.download_offset(), 5);
            firmware.pull_chunk(b"image", false).unwrap();
            assert_eq!(firmware.state(), FirmwareState::Downloaded);
            firmware.execute(p("/5/0/2"), b"").unwrap();
            firmware
                .complete_update(FirmwareUpdateResult::Success)
                .unwrap();
            assert_eq!(firmware.result(), FirmwareUpdateResult::Success);
        }
        assert_eq!(&storage.bytes[..10], b"pull-image");
    }

    #[cfg(feature = "fota")]
    #[test]
    fn firmware_reports_every_failure_cancel_and_defer_result() {
        let mut storage = TestFirmwareStorage::new();
        let mut firmware = FirmwareUpdate::new(&mut storage);

        for result in [
            FirmwareUpdateResult::NotEnoughFlash,
            FirmwareUpdateResult::OutOfRam,
            FirmwareUpdateResult::ConnectionLost,
            FirmwareUpdateResult::IntegrityFailure,
            FirmwareUpdateResult::UnsupportedPackage,
        ] {
            firmware
                .write(p("/5/0/1"), ResourceValue::Str("coap://repo/image"))
                .unwrap();
            firmware.download_failed(result).unwrap();
            assert_eq!(firmware.state(), FirmwareState::Idle);
            assert_eq!(firmware.result(), result);
        }
        firmware
            .write(p("/5/0/1"), ResourceValue::Str("not a URI"))
            .unwrap();
        assert_eq!(firmware.result(), FirmwareUpdateResult::InvalidUri);
        firmware
            .write(
                p("/5/0/1"),
                ResourceValue::Str("https://repo.example/image"),
            )
            .unwrap();
        assert_eq!(firmware.result(), FirmwareUpdateResult::UnsupportedProtocol);

        firmware
            .write(p("/5/0/0"), ResourceValue::Opaque(b"image"))
            .unwrap();
        firmware.execute(p("/5/0/2"), b"").unwrap();
        firmware
            .complete_update(FirmwareUpdateResult::UpdateFailed)
            .unwrap();
        assert_eq!(firmware.result(), FirmwareUpdateResult::UpdateFailed);

        firmware
            .write(p("/5/0/0"), ResourceValue::Opaque(b"image"))
            .unwrap();
        firmware.execute(p("/5/0/2"), b"").unwrap();
        firmware.defer_update().unwrap();
        assert_eq!(firmware.state(), FirmwareState::Downloaded);
        assert_eq!(firmware.result(), FirmwareUpdateResult::Deferred);
        firmware.execute(p("/5/0/10"), b"").unwrap();
        assert_eq!(firmware.state(), FirmwareState::Idle);
        assert_eq!(firmware.result(), FirmwareUpdateResult::Cancelled);
    }

    #[cfg(feature = "fota")]
    #[test]
    fn interrupted_firmware_pull_restarts_cleanly_from_offset_zero() {
        let mut storage = TestFirmwareStorage::new();
        {
            let mut firmware = FirmwareUpdate::new(&mut storage);
            firmware
                .write(p("/5/0/1"), ResourceValue::Str("coap://repo/image"))
                .unwrap();
            firmware.pull_chunk(b"partial", true).unwrap();
            assert_eq!(firmware.download_offset(), 7);
            firmware
                .download_failed(FirmwareUpdateResult::ConnectionLost)
                .unwrap();

            firmware
                .write(p("/5/0/1"), ResourceValue::Str("coap://repo/image"))
                .unwrap();
            assert_eq!(firmware.download_offset(), 0);
            firmware.pull_chunk(b"complete", false).unwrap();
            assert_eq!(firmware.state(), FirmwareState::Downloaded);
        }
        assert_eq!(&storage.bytes[..8], b"complete");
        assert_eq!(storage.cancelled, 1);
    }

    #[test]
    fn a_psk_account_does_not_expose_its_identity() {
        let security = Security {
            mode: security_mode::PSK,
            ..Security::nosec("coaps://localhost:5684", 1)
        };
        assert_eq!(
            security.read(p("/0/0/3")),
            Err(Error::Unauthorized),
            "the PSK identity is not a regular server's business"
        );
    }

    #[test]
    fn maximum_psk_credentials_round_trip_through_storage() {
        let identity = [b'i'; MAX_PSK_IDENTITY_LEN];
        let key = [0xa5; MAX_PSK_KEY_LEN];
        let credentials = PskCredentials::new(&identity, &key).unwrap();
        let mut storage = MemoryStorage {
            bytes: [0; 9 + MAX_SERVER_URI_LEN + MAX_PSK_IDENTITY_LEN + MAX_PSK_KEY_LEN],
            len: 0,
        };
        credentials.store(&mut storage, 7).unwrap();
        let loaded = PskCredentials::load(&storage, 7).unwrap();
        assert_eq!(loaded.identity(), identity);
        assert_eq!(loaded.key(), key);

        let security = Security::psk("coaps://localhost:5684", 1, &loaded);
        let configured = security.psk_credentials().unwrap();
        assert_eq!(configured.identity(), identity);
        assert_eq!(configured.key(), key);
    }

    #[test]
    fn bootstrap_security_account_has_no_short_server_id_or_server_object_pair() {
        let credentials = PskCredentials::new(b"bootstrap-device", &[0xa5; 32]).unwrap();
        let account = Security::bootstrap_psk("coaps://bootstrap.example:5684", &credentials);

        assert!(account.bootstrap_server);
        assert_eq!(account.short_server_id, None);
        assert_eq!(
            account.read(Path::parse("/0/0/1").unwrap()).unwrap(),
            ResourceValue::Bool(true)
        );
        assert_eq!(
            account.read(Path::parse("/0/0/10").unwrap()),
            Err(Error::NotFound)
        );
        assert_eq!(
            account.psk_credentials().unwrap().identity(),
            b"bootstrap-device"
        );
    }

    #[test]
    fn staged_security_is_fixed_capacity_validated_and_copy_rollback_is_exact() {
        let credentials = PskCredentials::new(b"device-1", &[0x5a; 32]).unwrap();
        let bootstrap = PskCredentials::new(b"bootstrap-1", &[0xa5; 32]).unwrap();
        let mut security: ProvisionedSecurity<3> = ProvisionedSecurity::new();
        security
            .insert_psk(0, "coaps://bootstrap.example:5684", true, None, bootstrap)
            .unwrap();
        security
            .insert_psk(
                1,
                "coaps://server.example:5684",
                false,
                Some(42),
                credentials,
            )
            .unwrap();
        security.validate().unwrap();

        let snapshot = security;
        security.bootstrap_delete_all();
        assert_eq!(security.instances(), &[0]);
        assert!(security.has_bootstrap_account());
        security = snapshot;
        assert_eq!(security.instances(), &[0, 1]);
        assert_eq!(security.read(p("/0/1/10")).unwrap(), ResourceValue::Int(42));
    }

    #[test]
    fn staged_security_reports_the_exact_missing_resource_and_duplicate_account_errors() {
        let mut security: ProvisionedSecurity<3> = ProvisionedSecurity::new();
        security.create(Some(7)).unwrap();
        security
            .write(p("/0/7/0"), ResourceValue::Str("coaps://one.example"))
            .unwrap();
        assert_eq!(
            security.validate(),
            Err(ProvisioningError::MissingMandatoryResource {
                object: 0,
                instance: 7,
                resource: 1,
            })
        );

        let credentials = PskCredentials::new(b"identity", &[0x11; 32]).unwrap();
        let mut duplicate: ProvisionedSecurity<2> = ProvisionedSecurity::new();
        duplicate
            .insert_psk(0, "coaps://bootstrap-1.example", true, None, credentials)
            .unwrap();
        duplicate
            .insert_psk(1, "coaps://bootstrap-2.example", true, None, credentials)
            .unwrap();
        assert_eq!(
            duplicate.validate(),
            Err(ProvisioningError::DuplicateBootstrapAccount)
        );
    }

    #[test]
    fn staged_server_accounts_require_complete_one_to_one_security_pairing() {
        let credentials = PskCredentials::new(b"device", &[0x22; 32]).unwrap();
        let mut security: ProvisionedSecurity<2> = ProvisionedSecurity::new();
        security
            .insert_psk(
                0,
                "coaps://server.example:5684",
                false,
                Some(42),
                credentials,
            )
            .unwrap();
        let mut servers: ProvisionedServer<2> = ProvisionedServer::new();

        assert_eq!(
            validate_server_accounts(&security, &servers),
            Err(ProvisioningError::MissingServerObject {
                short_server_id: 42,
            })
        );
        servers.insert(7, 42, 0, true, "UQ").unwrap();
        validate_server_accounts(&security, &servers).unwrap();
        assert_eq!(servers.read(p("/1/7/1")).unwrap(), ResourceValue::Int(0));
        assert_eq!(servers.read(p("/1/7/7")).unwrap(), ResourceValue::Str("UQ"));

        let snapshot = servers;
        servers.delete(7).unwrap();
        assert_eq!(
            validate_server_accounts(&security, &servers),
            Err(ProvisioningError::MissingServerObject {
                short_server_id: 42,
            })
        );
        servers = snapshot;
        validate_server_accounts(&security, &servers).unwrap();
    }

    #[test]
    fn staged_server_reports_mandatory_resource_and_orphan_security_errors() {
        let mut servers: ProvisionedServer<2> = ProvisionedServer::new();
        servers.create(Some(3)).unwrap();
        servers.write(p("/1/3/0"), ResourceValue::Int(77)).unwrap();
        assert_eq!(
            servers.validate(),
            Err(ProvisioningError::MissingMandatoryResource {
                object: 1,
                instance: 3,
                resource: 1,
            })
        );

        servers.insert(3, 77, 300, true, "U").unwrap();
        let security: ProvisionedSecurity<1> = ProvisionedSecurity::new();
        assert_eq!(
            validate_server_accounts(&security, &servers),
            Err(ProvisioningError::MissingSecurityObject {
                short_server_id: 77,
            })
        );
    }

    #[test]
    fn complete_factory_psk_account_round_trips_through_storage() {
        let account = FactoryPskAccount::new(
            "coaps://factory.example:5684",
            42,
            600,
            PskCredentials::new(b"factory-device", &[0x5a; 32]).unwrap(),
        )
        .unwrap();
        let mut storage = MemoryStorage {
            bytes: [0; 9 + MAX_SERVER_URI_LEN + MAX_PSK_IDENTITY_LEN + MAX_PSK_KEY_LEN],
            len: 0,
        };
        account.store(&mut storage, 8).unwrap();
        let loaded = FactoryPskAccount::load(&storage, 8).unwrap();

        assert_eq!(loaded.uri(), "coaps://factory.example:5684");
        assert_eq!(loaded.short_server_id(), 42);
        assert_eq!(loaded.lifetime_s(), 600);
        assert_eq!(loaded.credentials().identity(), b"factory-device");
        assert_eq!(loaded.credentials().key(), &[0x5a; 32]);
        assert_eq!(loaded.security().uri, loaded.uri());
        assert_eq!(loaded.server().short_server_id, 42);
        assert!(matches!(
            FactoryPskAccount::new(
                "coaps://factory.example:5684",
                42,
                600,
                PskCredentials::new(b"", b"").unwrap(),
            ),
            Err(Error::Malformed)
        ));
    }

    #[test]
    fn oversized_psk_credentials_are_refused_locally() {
        assert!(matches!(
            PskCredentials::new(&[0; MAX_PSK_IDENTITY_LEN + 1], &[0; 1]),
            Err(Error::CapacityExceeded)
        ));
        assert!(matches!(
            PskCredentials::new(&[0; 1], &[0; MAX_PSK_KEY_LEN + 1]),
            Err(Error::CapacityExceeded)
        ));
    }
}
