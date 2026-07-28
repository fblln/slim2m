//! Caller-owned storage for notifications produced while a server is unavailable.
//!
//! The core deliberately owns no payload buffers. Implementations of
//! [`NotificationStore`] decide where timestamped SenML snapshots live: fixed RAM,
//! flash, or a host-side file. The endpoint applies the protocol policy (`hqmax`,
//! oldest-first overflow, and acknowledgement) while this trait only provides storage.

use crate::access::ServerId;
use crate::{Error, Path};

/// Most resource selections carried by one composite observation.
pub const MAX_HISTORICAL_PATHS: usize = 8;

/// Metadata retained beside one encoded historical SenML notification.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HistoricalNotification {
    server: ServerId,
    paths: [Path; MAX_HISTORICAL_PATHS],
    path_len: u8,
    confirmable: bool,
    composite: bool,
    token: [u8; 8],
    token_len: u8,
    sequence: u32,
}

impl HistoricalNotification {
    #[cfg(feature = "cbor")]
    pub(crate) fn new(
        server: ServerId,
        paths: &[Path],
        confirmable: bool,
        composite: bool,
        token: &[u8],
        sequence: u32,
    ) -> Result<Self, Error> {
        if paths.is_empty() || paths.len() > MAX_HISTORICAL_PATHS || token.len() > 8 {
            return Err(Error::CapacityExceeded);
        }
        let mut stored_paths = [Path::ROOT; MAX_HISTORICAL_PATHS];
        stored_paths[..paths.len()].copy_from_slice(paths);
        let mut stored_token = [0u8; 8];
        stored_token[..token.len()].copy_from_slice(token);
        Ok(Self {
            server,
            paths: stored_paths,
            path_len: paths.len() as u8,
            confirmable,
            composite,
            token: stored_token,
            token_len: token.len() as u8,
            sequence,
        })
    }

    /// Server whose observation produced this notification.
    pub fn server(&self) -> ServerId {
        self.server
    }

    /// Resource components represented by the stored SenML payload.
    pub fn paths(&self) -> &[Path] {
        &self.paths[..self.path_len as usize]
    }

    /// Whether the notification must use a confirmable CoAP message.
    pub fn confirmable(&self) -> bool {
        self.confirmable
    }

    /// Whether the originating Observe operation was composite.
    pub fn composite(&self) -> bool {
        self.composite
    }

    /// Observe token assigned by the server.
    pub fn token(&self) -> &[u8] {
        &self.token[..self.token_len as usize]
    }

    /// Observe sequence value assigned when the change occurred.
    pub fn sequence(&self) -> u32 {
        self.sequence
    }
}

/// Persistent, caller-owned historical notification queue.
///
/// Keys returned by [`NotificationStore::push`] remain valid until `remove`. Records
/// returned by `oldest` must be ordered by insertion time. Payload methods copy through
/// caller buffers, so neither the endpoint nor this interface imposes an allocation.
pub trait NotificationStore {
    /// Whether at least one queued notification belongs to `server`.
    fn has_notifications(&self, server: ServerId) -> bool;

    /// Number of queued notifications containing `path` for `server`.
    fn count(&self, server: ServerId, path: Path) -> usize;

    /// Remove the oldest queued notification for `server` that contains `path`.
    ///
    /// With `path == None`, remove the oldest notification for that server regardless of
    /// selection. Returns whether a record was removed.
    fn discard_oldest(&mut self, server: ServerId, path: Option<Path>) -> bool;

    /// Store encoded SenML and return its stable implementation-defined key.
    fn push(&mut self, notification: HistoricalNotification, payload: &[u8]) -> Result<u32, Error>;

    /// Copy the oldest record for `server` into `payload`, returning key, metadata, length.
    fn oldest(
        &self,
        server: ServerId,
        payload: &mut [u8],
    ) -> Result<Option<(u32, HistoricalNotification, usize)>, Error>;

    /// Copy a record selected by its stable key into `payload`.
    fn load(&self, key: u32, payload: &mut [u8]) -> Result<(HistoricalNotification, usize), Error>;

    /// Permanently remove a delivered record.
    fn remove(&mut self, key: u32) -> Result<(), Error>;
}
