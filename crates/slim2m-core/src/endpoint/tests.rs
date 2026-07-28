use super::*;

use crate::access::{AccessControlObject, AclStore, AclTable, Rights};
use crate::coap::Type;
use crate::machine::Policy;
use crate::model::{Access, DataType, Object, ResourceDef, ResourceValue};
use core::cell::Cell;

/// A stand-in for `/3` Device: one readable string, one executable, one absent.
struct Device;

impl Object for Device {
    fn id(&self) -> u16 {
        3
    }
    fn instances(&self) -> &[u16] {
        &[0]
    }
    fn resources(&self) -> &[ResourceDef] {
        &[
            ResourceDef {
                id: 0,
                access: Access::R,
                multiple: false,
                ty: DataType::String,
            },
            ResourceDef {
                id: 4,
                access: Access::E,
                multiple: false,
                ty: DataType::Opaque,
            },
            ResourceDef {
                id: 6,
                access: Access::R,
                multiple: true,
                ty: DataType::Integer,
            },
        ]
    }
    fn read(&self, path: Path) -> Result<ResourceValue<'_>, Error> {
        match (path.resource(), path.resource_instance()) {
            (Some(6), Some(instance)) => Ok(ResourceValue::Int(instance as i64 + 10)),
            (Some(0), _) => Ok(ResourceValue::Str("slim2m")),
            _ => Err(Error::NotFound),
        }
    }
    fn resource_instances(&self, path: Path) -> &[u16] {
        if path.resource() == Some(6) {
            &[0, 1]
        } else {
            &[]
        }
    }
    fn execute(&mut self, path: Path, _args: &[u8]) -> Result<(), Error> {
        if path.resource() == Some(4) {
            Ok(())
        } else {
            Err(Error::NotAllowed)
        }
    }
}

struct WritableDevice {
    time: i64,
    offset: [u8; 6],
    timezone: [u8; 12],
}

impl Object for WritableDevice {
    fn id(&self) -> u16 {
        3
    }

    fn instances(&self) -> &[u16] {
        &[0]
    }

    fn resources(&self) -> &[ResourceDef] {
        &[
            ResourceDef {
                id: 13,
                access: Access::RW,
                multiple: false,
                ty: DataType::Time,
            },
            ResourceDef {
                id: 14,
                access: Access::RW,
                multiple: false,
                ty: DataType::String,
            },
            ResourceDef {
                id: 15,
                access: Access::RW,
                multiple: false,
                ty: DataType::String,
            },
        ]
    }

    fn read(&self, path: Path) -> Result<ResourceValue<'_>, Error> {
        match path.resource() {
            Some(13) => Ok(ResourceValue::Time(self.time)),
            Some(14) => Ok(ResourceValue::Str(
                core::str::from_utf8(&self.offset).map_err(|_| Error::Malformed)?,
            )),
            Some(15) => Ok(ResourceValue::Str(
                core::str::from_utf8(&self.timezone).map_err(|_| Error::Malformed)?,
            )),
            _ => Err(Error::NotFound),
        }
    }

    fn write(&mut self, path: Path, value: ResourceValue<'_>) -> Result<(), Error> {
        match (path.resource(), value) {
            (Some(13), ResourceValue::Time(value)) => self.time = value,
            (Some(14), ResourceValue::Str(value)) if value.len() == self.offset.len() => {
                self.offset.copy_from_slice(value.as_bytes());
            }
            (Some(15), ResourceValue::Str(value)) if value.len() == self.timezone.len() => {
                self.timezone.copy_from_slice(value.as_bytes());
            }
            (Some(14) | Some(15), ResourceValue::Str(_)) => {
                return Err(Error::BufferTooSmall);
            }
            _ => return Err(Error::TypeMismatch),
        }
        Ok(())
    }

    fn reset(&mut self, instance: u16) -> Result<(), Error> {
        if instance != 0 {
            return Err(Error::NotFound);
        }
        self.time = 0;
        self.offset.fill(0);
        self.timezone.fill(0);
        Ok(())
    }
}

struct Server1;

impl Object for Server1 {
    fn id(&self) -> u16 {
        1
    }
    fn instances(&self) -> &[u16] {
        &[0]
    }
    fn resources(&self) -> &[ResourceDef] {
        &[]
    }
    fn read(&self, _path: Path) -> Result<ResourceValue<'_>, Error> {
        Err(Error::NotFound)
    }
}

struct MuteServer {
    muted: bool,
}

impl Object for MuteServer {
    fn id(&self) -> u16 {
        1
    }
    fn instances(&self) -> &[u16] {
        &[0]
    }
    fn resources(&self) -> &[ResourceDef] {
        &[
            ResourceDef {
                id: 0,
                access: Access::R,
                multiple: false,
                ty: DataType::Unsigned,
            },
            ResourceDef {
                id: 23,
                access: Access::RW,
                multiple: false,
                ty: DataType::Boolean,
            },
        ]
    }
    fn read(&self, path: Path) -> Result<ResourceValue<'_>, Error> {
        match path.resource() {
            Some(0) => Ok(ResourceValue::Uint(1)),
            Some(23) => Ok(ResourceValue::Bool(self.muted)),
            _ => Err(Error::NotFound),
        }
    }
}

struct VersionedObject;

impl Object for VersionedObject {
    fn id(&self) -> u16 {
        44
    }
    fn version(&self) -> crate::model::ObjectVersion {
        crate::model::ObjectVersion::new(2, 2)
    }
    fn instances(&self) -> &[u16] {
        &[0]
    }
    fn resources(&self) -> &[ResourceDef] {
        &[]
    }
    fn read(&self, _path: Path) -> Result<ResourceValue<'_>, Error> {
        Err(Error::NotFound)
    }
}

struct Sensor<'a> {
    value: &'a Cell<f64>,
}

struct BoolSensor<'a> {
    value: &'a Cell<bool>,
}

impl Object for BoolSensor<'_> {
    fn id(&self) -> u16 {
        3304
    }
    fn instances(&self) -> &[u16] {
        &[0]
    }
    fn resources(&self) -> &[ResourceDef] {
        &[ResourceDef {
            id: 5850,
            access: Access::R,
            multiple: false,
            ty: DataType::Boolean,
        }]
    }
    fn read(&self, _path: Path) -> Result<ResourceValue<'_>, Error> {
        Ok(ResourceValue::Bool(self.value.get()))
    }
}

struct BindingServer<'a> {
    binding: &'a Cell<&'static str>,
    preferred: &'a Cell<Option<&'static str>>,
}

impl Object for BindingServer<'_> {
    fn id(&self) -> u16 {
        1
    }
    fn instances(&self) -> &[u16] {
        &[0]
    }
    fn resources(&self) -> &[ResourceDef] {
        &[
            ResourceDef {
                id: 0,
                access: Access::R,
                multiple: false,
                ty: DataType::Integer,
            },
            ResourceDef {
                id: 7,
                access: Access::RW,
                multiple: false,
                ty: DataType::String,
            },
            ResourceDef {
                id: 8,
                access: Access::E,
                multiple: false,
                ty: DataType::Opaque,
            },
            ResourceDef {
                id: 22,
                access: Access::RW,
                multiple: false,
                ty: DataType::String,
            },
        ]
    }
    fn read(&self, path: Path) -> Result<ResourceValue<'_>, Error> {
        match path.resource() {
            Some(0) => Ok(ResourceValue::Int(1)),
            Some(7) => Ok(ResourceValue::Str(self.binding.get())),
            Some(22) => self
                .preferred
                .get()
                .map(ResourceValue::Str)
                .ok_or(Error::NotFound),
            _ => Err(Error::NotFound),
        }
    }
    fn execute(&mut self, path: Path, _args: &[u8]) -> Result<(), Error> {
        if path.resource() == Some(8) {
            Ok(())
        } else {
            Err(Error::NotAllowed)
        }
    }
}

struct BindingDevice {
    binding: &'static str,
}

impl Object for BindingDevice {
    fn id(&self) -> u16 {
        3
    }
    fn instances(&self) -> &[u16] {
        &[0]
    }
    fn resources(&self) -> &[ResourceDef] {
        &[ResourceDef {
            id: 16,
            access: Access::R,
            multiple: false,
            ty: DataType::String,
        }]
    }
    fn read(&self, path: Path) -> Result<ResourceValue<'_>, Error> {
        if path.resource() == Some(16) {
            Ok(ResourceValue::Str(self.binding))
        } else {
            Err(Error::NotFound)
        }
    }
}

#[cfg(feature = "cbor")]
struct Config<'a> {
    first: &'a Cell<i64>,
    second: &'a Cell<i64>,
}

struct Dynamic {
    id: u16,
    single: bool,
    instances: [u16; 4],
    values: [i64; 4],
    len: usize,
}

struct AclOps {
    instances: [u16; 2],
    len: usize,
    value: i64,
}

impl Object for AclOps {
    fn id(&self) -> u16 {
        2048
    }
    fn instances(&self) -> &[u16] {
        &self.instances[..self.len]
    }
    fn resources(&self) -> &[ResourceDef] {
        &[
            ResourceDef {
                id: 0,
                access: Access::RW,
                multiple: false,
                ty: DataType::Integer,
            },
            ResourceDef {
                id: 1,
                access: Access::E,
                multiple: false,
                ty: DataType::None,
            },
        ]
    }
    fn read(&self, path: Path) -> Result<ResourceValue<'_>, Error> {
        if path.resource() == Some(0) {
            Ok(ResourceValue::Int(self.value))
        } else {
            Err(Error::NotAllowed)
        }
    }
    fn write(&mut self, path: Path, value: ResourceValue<'_>) -> Result<(), Error> {
        if path.resource() != Some(0) {
            return Err(Error::NotAllowed);
        }
        let ResourceValue::Int(value) = value else {
            return Err(Error::TypeMismatch);
        };
        self.value = value;
        Ok(())
    }
    fn execute(&mut self, path: Path, _args: &[u8]) -> Result<(), Error> {
        if path.resource() == Some(1) {
            Ok(())
        } else {
            Err(Error::NotAllowed)
        }
    }
    fn create(&mut self, requested: Option<u16>) -> Result<u16, Error> {
        let instance = requested.unwrap_or(1);
        if self.len == self.instances.len() || self.instances[..self.len].contains(&instance) {
            return Err(Error::Malformed);
        }
        self.instances[self.len] = instance;
        self.len += 1;
        Ok(instance)
    }
    fn delete(&mut self, instance: u16) -> Result<(), Error> {
        let index = self.instances[..self.len]
            .iter()
            .position(|current| *current == instance)
            .ok_or(Error::NotFound)?;
        self.instances.copy_within(index + 1..self.len, index);
        self.len -= 1;
        Ok(())
    }
}

struct DiscoverDevice;

impl Object for DiscoverDevice {
    fn id(&self) -> u16 {
        3
    }
    fn instances(&self) -> &[u16] {
        &[0]
    }
    fn resources(&self) -> &[ResourceDef] {
        &[
            ResourceDef {
                id: 1,
                access: Access::R,
                multiple: false,
                ty: DataType::String,
            },
            ResourceDef {
                id: 6,
                access: Access::R,
                multiple: true,
                ty: DataType::Integer,
            },
            ResourceDef {
                id: 7,
                access: Access::R,
                multiple: true,
                ty: DataType::Integer,
            },
        ]
    }
    fn read(&self, _path: Path) -> Result<ResourceValue<'_>, Error> {
        Err(Error::NotFound)
    }
    fn resource_instances(&self, path: Path) -> &[u16] {
        if matches!(path.resource(), Some(6 | 7)) {
            &[0, 1]
        } else {
            &[]
        }
    }
}

impl Dynamic {
    fn new(id: u16, single: bool, initial: &[u16]) -> Self {
        let mut instances = [0u16; 4];
        instances[..initial.len()].copy_from_slice(initial);
        Self {
            id,
            single,
            instances,
            values: [0; 4],
            len: initial.len(),
        }
    }

    fn index(&self, instance: u16) -> Option<usize> {
        self.instances[..self.len]
            .iter()
            .position(|current| *current == instance)
    }
}

impl Object for Dynamic {
    fn id(&self) -> u16 {
        self.id
    }
    fn instances(&self) -> &[u16] {
        &self.instances[..self.len]
    }
    fn resources(&self) -> &[ResourceDef] {
        &[ResourceDef {
            id: 1,
            access: Access::RW,
            multiple: false,
            ty: DataType::Integer,
        }]
    }
    fn read(&self, path: Path) -> Result<ResourceValue<'_>, Error> {
        let index = self
            .index(path.instance().ok_or(Error::NotFound)?)
            .ok_or(Error::NotFound)?;
        Ok(ResourceValue::Int(self.values[index]))
    }
    fn write(&mut self, path: Path, value: ResourceValue<'_>) -> Result<(), Error> {
        let ResourceValue::Int(value) = value else {
            return Err(Error::TypeMismatch);
        };
        let index = self
            .index(path.instance().ok_or(Error::NotFound)?)
            .ok_or(Error::NotFound)?;
        self.values[index] = value;
        Ok(())
    }
    fn create(&mut self, requested: Option<u16>) -> Result<u16, Error> {
        let instance = if self.single {
            requested.unwrap_or(0)
        } else {
            requested.unwrap_or_else(|| {
                (0..u16::MAX)
                    .find(|candidate| self.index(*candidate).is_none())
                    .unwrap_or(0)
            })
        };
        if (self.single && instance != 0) || self.index(instance).is_some() {
            return Err(Error::Malformed);
        }
        if self.len == self.instances.len() {
            return Err(Error::CapacityExceeded);
        }
        self.instances[self.len] = instance;
        self.values[self.len] = 0;
        self.len += 1;
        Ok(instance)
    }
    fn delete(&mut self, instance: u16) -> Result<(), Error> {
        if instance == 0 {
            return Err(Error::NotAllowed);
        }
        let index = self.index(instance).ok_or(Error::NotFound)?;
        self.instances.copy_within(index + 1..self.len, index);
        self.values.copy_within(index + 1..self.len, index);
        self.len -= 1;
        Ok(())
    }
    fn reset(&mut self, instance: u16) -> Result<(), Error> {
        let index = self.index(instance).ok_or(Error::NotFound)?;
        self.values[index] = 0;
        Ok(())
    }
}

#[cfg(feature = "cbor")]
impl Object for Config<'_> {
    fn id(&self) -> u16 {
        1024
    }
    fn instances(&self) -> &[u16] {
        &[0]
    }
    fn resources(&self) -> &[ResourceDef] {
        &[
            ResourceDef {
                id: 1,
                access: Access::RW,
                multiple: false,
                ty: DataType::Integer,
            },
            ResourceDef {
                id: 2,
                access: Access::RW,
                multiple: false,
                ty: DataType::Integer,
            },
            ResourceDef {
                id: 3,
                access: Access::R,
                multiple: false,
                ty: DataType::Integer,
            },
        ]
    }
    fn read(&self, path: Path) -> Result<ResourceValue<'_>, Error> {
        match path.resource() {
            Some(1) => Ok(ResourceValue::Int(self.first.get())),
            Some(2) => Ok(ResourceValue::Int(self.second.get())),
            Some(3) => Ok(ResourceValue::Int(3)),
            _ => Err(Error::NotFound),
        }
    }
    fn write(&mut self, path: Path, value: ResourceValue<'_>) -> Result<(), Error> {
        let ResourceValue::Int(value) = value else {
            return Err(Error::TypeMismatch);
        };
        match path.resource() {
            Some(1) => self.first.set(value),
            Some(2) => self.second.set(value),
            _ => return Err(Error::NotAllowed),
        }
        Ok(())
    }
    fn validate_write(&self, _path: Path, value: ResourceValue<'_>) -> Result<(), Error> {
        match value {
            ResourceValue::Int(99) => Err(Error::Malformed),
            ResourceValue::Int(_) => Ok(()),
            _ => Err(Error::TypeMismatch),
        }
    }
    fn reset(&mut self, instance: u16) -> Result<(), Error> {
        if instance != 0 {
            return Err(Error::NotFound);
        }
        self.first.set(0);
        self.second.set(0);
        Ok(())
    }
}

impl Object for Sensor<'_> {
    fn id(&self) -> u16 {
        3303
    }
    fn instances(&self) -> &[u16] {
        &[0]
    }
    fn resources(&self) -> &[ResourceDef] {
        &[ResourceDef {
            id: 5700,
            access: Access::R,
            multiple: false,
            ty: DataType::Float,
        }]
    }
    fn read(&self, _path: Path) -> Result<ResourceValue<'_>, Error> {
        Ok(ResourceValue::Float(self.value.get()))
    }
}

/// Deterministic entropy: the retransmission jitter must not make tests flaky.
struct FixedRng;

impl Rng for FixedRng {
    fn fill(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        dest.fill(0);
        Ok(())
    }
}

#[cfg(feature = "cbor")]
#[derive(Clone, Copy)]
struct TestHistoricalEntry {
    key: u32,
    notification: HistoricalNotification,
    payload: [u8; 128],
    len: usize,
}

#[cfg(feature = "cbor")]
struct TestNotificationStore {
    entries: [Option<TestHistoricalEntry>; 3],
    next_key: u32,
}

#[cfg(feature = "cbor")]
impl TestNotificationStore {
    const fn new() -> Self {
        Self {
            entries: [None; 3],
            next_key: 1,
        }
    }

    fn oldest_index(&self, server: ServerId, path: Option<Path>) -> Option<usize> {
        self.entries
            .iter()
            .enumerate()
            .filter_map(|(index, entry)| {
                let entry = entry.as_ref()?;
                (entry.notification.server() == server
                    && path.is_none_or(|path| entry.notification.paths().contains(&path)))
                .then_some((index, entry.key))
            })
            .min_by_key(|(_, key)| *key)
            .map(|(index, _)| index)
    }
}

#[cfg(feature = "cbor")]
impl NotificationStore for TestNotificationStore {
    fn has_notifications(&self, server: ServerId) -> bool {
        self.entries
            .iter()
            .flatten()
            .any(|entry| entry.notification.server() == server)
    }

    fn count(&self, server: ServerId, path: Path) -> usize {
        self.entries
            .iter()
            .flatten()
            .filter(|entry| {
                entry.notification.server() == server && entry.notification.paths().contains(&path)
            })
            .count()
    }

    fn discard_oldest(&mut self, server: ServerId, path: Option<Path>) -> bool {
        let Some(index) = self.oldest_index(server, path) else {
            return false;
        };
        self.entries[index] = None;
        true
    }

    fn push(&mut self, notification: HistoricalNotification, payload: &[u8]) -> Result<u32, Error> {
        if payload.len() > 128 {
            return Err(Error::BufferTooSmall);
        }
        let slot = self
            .entries
            .iter_mut()
            .find(|entry| entry.is_none())
            .ok_or(Error::CapacityExceeded)?;
        let key = self.next_key;
        self.next_key += 1;
        let mut stored = [0u8; 128];
        stored[..payload.len()].copy_from_slice(payload);
        *slot = Some(TestHistoricalEntry {
            key,
            notification,
            payload: stored,
            len: payload.len(),
        });
        Ok(key)
    }

    fn oldest(
        &self,
        server: ServerId,
        payload: &mut [u8],
    ) -> Result<Option<(u32, HistoricalNotification, usize)>, Error> {
        let Some(index) = self.oldest_index(server, None) else {
            return Ok(None);
        };
        let entry = self.entries[index].unwrap();
        if payload.len() < entry.len {
            return Err(Error::BufferTooSmall);
        }
        payload[..entry.len].copy_from_slice(&entry.payload[..entry.len]);
        Ok(Some((entry.key, entry.notification, entry.len)))
    }

    fn load(&self, key: u32, payload: &mut [u8]) -> Result<(HistoricalNotification, usize), Error> {
        let entry = self
            .entries
            .iter()
            .flatten()
            .find(|entry| entry.key == key)
            .ok_or(Error::NotFound)?;
        if payload.len() < entry.len {
            return Err(Error::BufferTooSmall);
        }
        payload[..entry.len].copy_from_slice(&entry.payload[..entry.len]);
        Ok((entry.notification, entry.len))
    }

    fn remove(&mut self, key: u32) -> Result<(), Error> {
        let entry = self
            .entries
            .iter_mut()
            .find(|entry| entry.is_some_and(|entry| entry.key == key))
            .ok_or(Error::NotFound)?;
        *entry = None;
        Ok(())
    }
}

#[cfg(feature = "cbor")]
struct StoringServer<'a> {
    enabled: &'a Cell<bool>,
}

#[cfg(feature = "cbor")]
impl Object for StoringServer<'_> {
    fn id(&self) -> u16 {
        1
    }

    fn instances(&self) -> &[u16] {
        &[0]
    }

    fn resources(&self) -> &[ResourceDef] {
        &[
            ResourceDef {
                id: 0,
                access: Access::R,
                multiple: false,
                ty: DataType::Unsigned,
            },
            ResourceDef {
                id: 6,
                access: Access::RW,
                multiple: false,
                ty: DataType::Boolean,
            },
        ]
    }

    fn read(&self, path: Path) -> Result<ResourceValue<'_>, Error> {
        match path.resource() {
            Some(0) => Ok(ResourceValue::Uint(1)),
            Some(6) => Ok(ResourceValue::Bool(self.enabled.get())),
            _ => Err(Error::NotFound),
        }
    }
}

#[cfg(feature = "fota")]
struct WireFirmwareStorage {
    bytes: [u8; 64],
    len: usize,
}

#[cfg(feature = "fota")]
impl crate::objects::FirmwareStorage for WireFirmwareStorage {
    fn begin(
        &mut self,
        _source: crate::objects::FirmwareSource<'_>,
    ) -> Result<(), crate::objects::FirmwareUpdateResult> {
        self.len = 0;
        Ok(())
    }

    fn write(
        &mut self,
        offset: u32,
        bytes: &[u8],
    ) -> Result<(), crate::objects::FirmwareUpdateResult> {
        let offset = offset as usize;
        let end = offset + bytes.len();
        if end > self.bytes.len() {
            return Err(crate::objects::FirmwareUpdateResult::NotEnoughFlash);
        }
        self.bytes[offset..end].copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }

    fn finish(&mut self) -> Result<(), crate::objects::FirmwareUpdateResult> {
        Ok(())
    }

    fn cancel(&mut self) {
        self.len = 0;
    }
}

fn sid(n: u16) -> ServerId {
    ServerId::new(n).unwrap()
}

fn set_sensor_attributes(endpoint: &mut Endpoint<'_, '_, 1, 4>, id: u16, query: &str) {
    let mut request_buf = [0u8; 128];
    let mut request = Encoder::new(&mut request_buf, Type::Con, method::PUT, id, b"a").unwrap();
    request
        .uri_path(Path::parse("/3303/0/5700").unwrap())
        .unwrap();
    request.option_str(option::URI_QUERY, query).unwrap();
    let len = request.finish();
    let mut out = [0u8; 256];
    let response = endpoint
        .receive(0, sid(1), &request_buf[..len], &mut out, &mut FixedRng)
        .unwrap()
        .unwrap();
    assert_eq!(
        Message::decode(response.bytes).unwrap().response_code(),
        codes::CHANGED
    );
}

fn observe_sensor(endpoint: &mut Endpoint<'_, '_, 1, 4>, id: u16) {
    let mut request_buf = [0u8; 128];
    let mut request =
        Encoder::new(&mut request_buf, Type::Con, method::GET, id, b"sensor").unwrap();
    request.option_uint(option::OBSERVE, 0).unwrap();
    request
        .uri_path(Path::parse("/3303/0/5700").unwrap())
        .unwrap();
    let len = request.finish();
    let mut out = [0u8; 256];
    endpoint
        .receive(0, sid(1), &request_buf[..len], &mut out, &mut FixedRng)
        .unwrap()
        .unwrap();
}

fn acknowledge(endpoint: &mut Endpoint<'_, '_, 1, 4>, notification: &Message<'_>, now: Millis) {
    let ack = [
        0x60,
        0x00,
        (notification.id >> 8) as u8,
        notification.id as u8,
    ];
    endpoint
        .receive(now, sid(1), &ack, &mut [0u8; 64], &mut FixedRng)
        .unwrap();
}

fn bootstrap_put(
    endpoint: &mut Endpoint<'_, '_, 1, 4>,
    id: u16,
    path: &str,
    format: ContentFormat,
    payload: &[u8],
) -> Code {
    let mut request = [0u8; 768];
    let mut encoder = Encoder::new(&mut request, Type::Con, method::PUT, id, b"bs").unwrap();
    encoder.uri_path(Path::parse(path).unwrap()).unwrap();
    encoder
        .option_uint(option::CONTENT_FORMAT, format.id() as u32)
        .unwrap();
    encoder.payload(payload).unwrap();
    let request_len = encoder.finish();
    let mut response = [0u8; 256];
    let emit = endpoint
        .receive_bootstrap(
            id as Millis,
            &request[..request_len],
            &mut response,
            &mut FixedRng,
        )
        .unwrap()
        .unwrap();
    assert_eq!(emit.destination, Destination::Bootstrap);
    Message::decode(emit.bytes).unwrap().response_code()
}

fn bootstrap_delete_request(
    endpoint: &mut Endpoint<'_, '_, 1, 4>,
    id: u16,
    path: Option<&str>,
) -> Code {
    let mut request = [0u8; 128];
    let mut encoder = Encoder::new(&mut request, Type::Con, method::DELETE, id, b"bsd").unwrap();
    if let Some(path) = path {
        encoder.uri_path(Path::parse(path).unwrap()).unwrap();
    }
    let request_len = encoder.finish();
    let mut response = [0u8; 128];
    let emit = endpoint
        .receive_bootstrap(
            id as Millis,
            &request[..request_len],
            &mut response,
            &mut FixedRng,
        )
        .unwrap()
        .unwrap();
    assert_eq!(emit.destination, Destination::Bootstrap);
    Message::decode(emit.bytes).unwrap().response_code()
}

fn bootstrap_finish(endpoint: &mut Endpoint<'_, '_, 1, 4>, id: u16) -> Code {
    let mut request = [0u8; 64];
    let mut encoder = Encoder::new(&mut request, Type::Con, method::POST, id, b"bsf").unwrap();
    encoder.option_str(option::URI_PATH, "bs").unwrap();
    let request_len = encoder.finish();
    let mut response = [0u8; 128];
    let emit = endpoint
        .receive_bootstrap(
            id as Millis,
            &request[..request_len],
            &mut response,
            &mut FixedRng,
        )
        .unwrap()
        .unwrap();
    assert_eq!(emit.destination, Destination::Bootstrap);
    Message::decode(emit.bytes).unwrap().response_code()
}

#[allow(clippy::too_many_arguments)]
fn acl_request<A: AccessControl, const T: usize>(
    endpoint: &mut Endpoint<'_, '_, 2, 4, A, T>,
    server: ServerId,
    id: u16,
    method: u8,
    path: &str,
    accept: Option<ContentFormat>,
    query: Option<&str>,
    content_format: Option<ContentFormat>,
    payload: &[u8],
) -> Code {
    let mut request_buf = [0u8; 256];
    let mut request = Encoder::new(&mut request_buf, Type::Con, method, id, b"acl").unwrap();
    request.uri_path(Path::parse(path).unwrap()).unwrap();
    if let Some(accept) = accept {
        request
            .option_uint(option::ACCEPT, accept.id() as u32)
            .unwrap();
    }
    if let Some(content_format) = content_format {
        request
            .option_uint(option::CONTENT_FORMAT, content_format.id() as u32)
            .unwrap();
    }
    if let Some(query) = query {
        request.option_str(option::URI_QUERY, query).unwrap();
    }
    if !payload.is_empty() {
        request.payload(payload).unwrap();
    }
    let len = request.finish();
    let mut out = [0u8; 512];
    let response = endpoint
        .receive(10, server, &request_buf[..len], &mut out, &mut FixedRng)
        .unwrap()
        .unwrap();
    Message::decode(response.bytes).unwrap().response_code()
}

macro_rules! sensor_endpoint {
    ($endpoint:ident, $value:ident) => {
        let $value = Cell::new(0.0);
        let mut sensor = Sensor { value: &$value };
        let mut objects: [&mut dyn Object; 1] = [&mut sensor];
        let client: Client<'_, '_, 1, 4> = Client::new(&mut objects, Policy::default());
        let mut $endpoint: Endpoint<'_, '_, 1, 4> = Endpoint::new(client, "urn:example:sensor");
        $endpoint.add_server(sid(1)).unwrap();
    };
}

/// A registered endpoint plus the location the fake server assigned.
macro_rules! endpoint {
    ($ep:ident) => {
        let mut device = Device;
        let mut server = Server1;
        let mut objects: [&mut dyn Object; 2] = [&mut server, &mut device];
        let client: Client<'_, '_, 1, 4> = Client::new(&mut objects, Policy::default());
        #[allow(unused_mut)]
        let mut $ep: Endpoint<'_, '_, 1, 4> = Endpoint::new(client, "urn:example:device-1234");
        $ep.add_server(sid(1)).unwrap();
    };
}

/// Encode a 2.01 Created carrying `Location-Path: rd/xyz`, as Leshan answers.
fn register_response(buf: &mut [u8], request: &Message<'_>) -> usize {
    let mut enc = Encoder::respond(buf, request, codes::CREATED, 0).unwrap();
    enc.option_str(option::LOCATION_PATH, "rd").unwrap();
    enc.option_str(option::LOCATION_PATH, "xyz").unwrap();
    enc.finish()
}

/// Drive Start, and hand the 2.01 back. Returns the endpoint, registered.
macro_rules! registered {
    ($ep:ident) => {
        endpoint!($ep);
        {
            let mut out = [0u8; 512];
            let emit = $ep
                .handle(0, sid(1), Input::Start, &mut out, &mut FixedRng)
                .unwrap()
                .expect("Start must produce a Register");
            let mut request_bytes = [0u8; 512];
            request_bytes[..emit.bytes.len()].copy_from_slice(emit.bytes);
            let n = emit.bytes.len();

            let request = Message::decode(&request_bytes[..n]).unwrap();
            let mut response = [0u8; 128];
            let r = register_response(&mut response, &request);

            let mut out2 = [0u8; 512];
            $ep.receive(10, sid(1), &response[..r], &mut out2, &mut FixedRng)
                .unwrap();
        }
    };
}

macro_rules! binding_endpoint {
    ($ep:ident, $server_binding:ident, $preferred:ident) => {
        let $server_binding = Cell::new("UT");
        let $preferred = Cell::new(Some("T"));
        let mut binding_server = BindingServer {
            binding: &$server_binding,
            preferred: &$preferred,
        };
        let mut binding_device = BindingDevice { binding: "UT" };
        let mut binding_objects: [&mut dyn Object; 2] = [&mut binding_server, &mut binding_device];
        let binding_client: Client<'_, '_, 1, 1> =
            Client::new(&mut binding_objects, Policy::default());
        let mut $ep: Endpoint<'_, '_, 1, 1> = Endpoint::new(binding_client, "urn:example:binding");
        $ep.add_server(sid(1)).unwrap();
        $ep.set_supported_bindings(BindingSet::parse("UT").unwrap())
            .unwrap();
    };
}

fn register_binding_endpoint(endpoint: &mut Endpoint<'_, '_, 1, 1>) -> Binding {
    let mut out = [0u8; 512];
    let emit = endpoint
        .handle(0, sid(1), Input::Start, &mut out, &mut FixedRng)
        .unwrap()
        .unwrap();
    let binding = emit.binding;
    let mut request = [0u8; 512];
    request[..emit.bytes.len()].copy_from_slice(emit.bytes);
    let request = Message::decode(&request[..emit.bytes.len()]).unwrap();
    let mut accepted = [0u8; 64];
    let accepted_len = register_response(&mut accepted, &request);
    endpoint
        .receive(
            1,
            sid(1),
            &accepted[..accepted_len],
            &mut [0u8; 128],
            &mut FixedRng,
        )
        .unwrap();
    binding
}

/// The acceptance criterion: a datagram drives the state machine, and the caller never
/// interprets a byte of CoAP.
#[test]
fn a_register_response_drives_the_state_machine_without_the_caller_parsing_coap() {
    endpoint!(ep);
    assert_eq!(ep.state(sid(1)), Some(State::Stopped));

    let mut out = [0u8; 512];
    let emit = ep
        .handle(0, sid(1), Input::Start, &mut out, &mut FixedRng)
        .unwrap()
        .expect("Start must produce a Register");
    assert_eq!(emit.destination, Destination::Server(sid(1)));

    let mut request_bytes = [0u8; 512];
    let n = emit.bytes.len();
    request_bytes[..n].copy_from_slice(emit.bytes);
    let request = Message::decode(&request_bytes[..n]).unwrap();

    assert_eq!(request.ty, Type::Con, "Register must be confirmable");
    assert_eq!(request.code, method::POST);
    assert_eq!(request.option(option::URI_PATH).unwrap(), b"rd");
    assert_eq!(ep.state(sid(1)), Some(State::Registering));

    // Each query parameter is its own Uri-Query option (RFC 7252 §6.4).
    let mut saw_ep = false;
    let mut saw_lt = false;
    for (number, value) in request.options().flatten() {
        if number == option::URI_QUERY {
            let text = core::str::from_utf8(value).unwrap();
            assert!(!text.contains('&'), "one argument per option, got {text:?}");
            // A URN's colons are query-legal (RFC 3986 pchar) and must reach the
            // server unencoded, or it registers the client under a mangled identity.
            saw_ep |= text == "ep=urn:example:device-1234";
            saw_lt |= text.starts_with("lt=");
        }
    }
    assert!(saw_ep, "the endpoint name must be in the query");
    assert!(saw_lt, "the lifetime must be in the query");

    // The payload is the object list, generated from the live model.
    let payload = core::str::from_utf8(request.payload).unwrap();
    assert!(payload.contains("</1/0>"), "got {payload:?}");
    assert!(payload.contains("</3/0>"), "got {payload:?}");
    assert!(
        !payload.contains("</0/"),
        "Security must never be reported: {payload:?}"
    );

    let mut response = [0u8; 128];
    let r = register_response(&mut response, &request);
    let mut out2 = [0u8; 512];
    ep.receive(10, sid(1), &response[..r], &mut out2, &mut FixedRng)
        .unwrap();

    assert_eq!(ep.state(sid(1)), Some(State::Registered));
    assert_eq!(ep.location(sid(1)), Some("rd/xyz"));
}

#[test]
fn client_initiated_bootstrap_routes_post_bs_to_the_distinct_bootstrap_account() {
    let mut device = Device;
    let mut objects: [&mut dyn Object; 1] = [&mut device];
    let client: Client<'_, '_, 1, 4> = Client::new(
        &mut objects,
        Policy {
            have_credentials: false,
            have_bootstrap_server_account: true,
            ..Policy::default()
        },
    );
    let mut endpoint: Endpoint<'_, '_, 1, 4> =
        Endpoint::new(client, "urn:example:bootstrap-client");
    endpoint.add_server(sid(42)).unwrap();

    let mut out = [0u8; 256];
    let emit = endpoint
        .handle(100, sid(42), Input::Start, &mut out, &mut FixedRng)
        .unwrap()
        .expect("a pre-provisioned bootstrap account must produce a request");
    assert_eq!(emit.destination, Destination::Bootstrap);
    assert_eq!(emit.binding, Binding::Udp);

    let request = Message::decode(emit.bytes).unwrap();
    assert_eq!(request.ty, Type::Con);
    assert_eq!(request.code, method::POST);
    assert_eq!(request.option(option::URI_PATH), Some(&b"bs"[..]));
    assert!(request.options().flatten().any(|(number, value)| {
        number == option::URI_QUERY && value == b"ep=urn:example:bootstrap-client"
    }));
    assert!(request.payload.is_empty());
    assert_eq!(endpoint.state(sid(42)), Some(State::Bootstrapping));

    let mut accepted = [0u8; 32];
    let accepted_len = Encoder::respond(&mut accepted, &request, codes::CHANGED, 0)
        .unwrap()
        .finish();
    endpoint
        .receive(
            101,
            sid(42),
            &accepted[..accepted_len],
            &mut [0u8; 64],
            &mut FixedRng,
        )
        .unwrap();
    assert_eq!(
        endpoint.wake_at(),
        Some(100 + crate::exchange::EXCHANGE_LIFETIME_MS)
    );
}

#[cfg(feature = "cbor")]
#[test]
fn bootstrap_pack_request_replaces_complete_objects_atomically_and_registers() {
    use crate::objects::{ProvisionedSecurity, ProvisionedServer, PskCredentials};

    let credentials = PskCredentials::new(b"old", &[0x11; 16]).unwrap();
    let mut security: ProvisionedSecurity<3> = ProvisionedSecurity::new();
    security
        .insert_psk(0, "coaps://bootstrap.example", true, None, credentials)
        .unwrap();
    security
        .insert_psk(1, "coaps://old.example", false, Some(42), credentials)
        .unwrap();
    let mut servers: ProvisionedServer<2> = ProvisionedServer::new();
    servers.insert(0, 42, 300, true, "U").unwrap();
    let mut objects: [&mut dyn Object; 2] = [&mut security, &mut servers];
    let client: Client<'_, '_, 1, 4> = Client::new(
        &mut objects,
        Policy {
            have_credentials: false,
            have_bootstrap_server_account: true,
            ..Policy::default()
        },
    );
    let mut endpoint: Endpoint<'_, '_, 1, 4> = Endpoint::new(client, "urn:example:bspack");
    endpoint.set_bootstrap_pack_request(true);
    endpoint.add_server(sid(42)).unwrap();

    let mut request_out = [0u8; 512];
    let request = endpoint
        .handle(0, sid(42), Input::Start, &mut request_out, &mut FixedRng)
        .unwrap()
        .unwrap();
    let mut request_bytes = [0u8; 512];
    request_bytes[..request.bytes.len()].copy_from_slice(request.bytes);
    let request = Message::decode(&request_bytes[..request.bytes.len()]).unwrap();
    assert_eq!(request.code, method::GET);
    assert_eq!(request.option(option::URI_PATH), Some(&b"bspack"[..]));
    assert_eq!(
        request.option_uint(option::ACCEPT),
        Some(ContentFormat::SenmlCbor.id() as u32)
    );
    assert!(request
        .options()
        .flatten()
        .any(|(number, value)| { number == option::URI_QUERY && value == b"acc=</0/0>" }));

    let identity = b"new-device";
    let key = [0x77; 24];
    let pack_records = [
        SenmlRecord {
            path: Path::parse("/0/2/0").unwrap(),
            time: None,
            value: ResourceValue::Str("coaps://new.example"),
        },
        SenmlRecord {
            path: Path::parse("/0/2/1").unwrap(),
            time: None,
            value: ResourceValue::Bool(false),
        },
        SenmlRecord {
            path: Path::parse("/0/2/2").unwrap(),
            time: None,
            value: ResourceValue::Int(crate::objects::security_mode::PSK),
        },
        SenmlRecord {
            path: Path::parse("/0/2/3").unwrap(),
            time: None,
            value: ResourceValue::Opaque(identity),
        },
        SenmlRecord {
            path: Path::parse("/0/2/4").unwrap(),
            time: None,
            value: ResourceValue::Opaque(&[]),
        },
        SenmlRecord {
            path: Path::parse("/0/2/5").unwrap(),
            time: None,
            value: ResourceValue::Opaque(&key),
        },
        SenmlRecord {
            path: Path::parse("/0/2/10").unwrap(),
            time: None,
            value: ResourceValue::Int(42),
        },
        SenmlRecord {
            path: Path::parse("/1/1/0").unwrap(),
            time: None,
            value: ResourceValue::Int(42),
        },
        SenmlRecord {
            path: Path::parse("/1/1/1").unwrap(),
            time: None,
            value: ResourceValue::Int(600),
        },
        SenmlRecord {
            path: Path::parse("/1/1/6").unwrap(),
            time: None,
            value: ResourceValue::Bool(true),
        },
        SenmlRecord {
            path: Path::parse("/1/1/7").unwrap(),
            time: None,
            value: ResourceValue::Str("U"),
        },
    ];
    let mut pack = [0u8; 768];
    let pack_len = crate::senml::encode(Path::ROOT, None, &pack_records, &mut pack).unwrap();
    let mut response = [0u8; 1024];
    let mut response_encoder =
        Encoder::respond(&mut response, &request, codes::CONTENT, 0).unwrap();
    response_encoder
        .option_uint(option::CONTENT_FORMAT, ContentFormat::SenmlCbor.id() as u32)
        .unwrap();
    response_encoder.payload(&pack[..pack_len]).unwrap();
    let response_len = response_encoder.finish();
    let mut prepared = [None; 16];
    endpoint
        .receive_bootstrap_pack(
            1,
            &response[..response_len],
            &mut prepared,
            &mut [0u8; 1024],
            &mut [0u8; 512],
            &mut FixedRng,
        )
        .unwrap();

    let security_object = endpoint.client().object(0).unwrap();
    assert_eq!(security_object.instance_count(), 2);
    assert_eq!(
        security_object.read(Path::parse("/0/2/0").unwrap()),
        Ok(ResourceValue::Str("coaps://new.example"))
    );
    assert_eq!(
        endpoint
            .client()
            .object(1)
            .unwrap()
            .read(Path::parse("/1/1/1").unwrap()),
        Ok(ResourceValue::Int(600))
    );
    let mut register_out = [0u8; 512];
    let register = endpoint
        .poll(2, &mut register_out, &mut FixedRng)
        .unwrap()
        .expect("a valid pack completes bootstrap without Bootstrap-Finish");
    assert_eq!(register.destination, Destination::Server(sid(42)));
}

#[cfg(feature = "cbor")]
#[test]
fn inconsistent_bootstrap_pack_restores_old_accounts_and_falls_back_to_post_bs() {
    use crate::objects::{ProvisionedSecurity, ProvisionedServer, PskCredentials};

    let credentials = PskCredentials::new(b"old", &[0x22; 16]).unwrap();
    let mut security: ProvisionedSecurity<3> = ProvisionedSecurity::new();
    security
        .insert_psk(0, "coaps://bootstrap.example", true, None, credentials)
        .unwrap();
    security
        .insert_psk(1, "coaps://old.example", false, Some(42), credentials)
        .unwrap();
    let mut servers: ProvisionedServer<2> = ProvisionedServer::new();
    servers.insert(0, 42, 300, true, "U").unwrap();
    let mut objects: [&mut dyn Object; 2] = [&mut security, &mut servers];
    let client: Client<'_, '_, 1, 4> = Client::new(
        &mut objects,
        Policy {
            have_credentials: false,
            have_bootstrap_server_account: true,
            ..Policy::default()
        },
    );
    let mut endpoint: Endpoint<'_, '_, 1, 4> = Endpoint::new(client, "urn:example:bspack-rollback");
    endpoint.set_bootstrap_pack_request(true);
    endpoint.add_server(sid(42)).unwrap();
    let mut request_out = [0u8; 512];
    let request = endpoint
        .handle(0, sid(42), Input::Start, &mut request_out, &mut FixedRng)
        .unwrap()
        .unwrap();
    let mut request_bytes = [0u8; 512];
    request_bytes[..request.bytes.len()].copy_from_slice(request.bytes);
    let request = Message::decode(&request_bytes[..request.bytes.len()]).unwrap();

    // This complete Security instance names server 43, but the untouched Server Object
    // still names 42. Consistency validation must fail after staging and restore /0.
    let bad_records = [
        SenmlRecord {
            path: Path::parse("/0/2/0").unwrap(),
            time: None,
            value: ResourceValue::Str("coaps://bad.example"),
        },
        SenmlRecord {
            path: Path::parse("/0/2/1").unwrap(),
            time: None,
            value: ResourceValue::Bool(false),
        },
        SenmlRecord {
            path: Path::parse("/0/2/2").unwrap(),
            time: None,
            value: ResourceValue::Int(crate::objects::security_mode::PSK),
        },
        SenmlRecord {
            path: Path::parse("/0/2/3").unwrap(),
            time: None,
            value: ResourceValue::Opaque(b"bad"),
        },
        SenmlRecord {
            path: Path::parse("/0/2/4").unwrap(),
            time: None,
            value: ResourceValue::Opaque(&[]),
        },
        SenmlRecord {
            path: Path::parse("/0/2/5").unwrap(),
            time: None,
            value: ResourceValue::Opaque(&[0x33; 16]),
        },
        SenmlRecord {
            path: Path::parse("/0/2/10").unwrap(),
            time: None,
            value: ResourceValue::Int(43),
        },
    ];
    let mut pack = [0u8; 512];
    let pack_len = crate::senml::encode(Path::ROOT, None, &bad_records, &mut pack).unwrap();
    let mut response = [0u8; 768];
    let mut encoder = Encoder::respond(&mut response, &request, codes::CONTENT, 0).unwrap();
    encoder
        .option_uint(option::CONTENT_FORMAT, ContentFormat::SenmlCbor.id() as u32)
        .unwrap();
    encoder.payload(&pack[..pack_len]).unwrap();
    let response_len = encoder.finish();
    let mut fallback_out = [0u8; 512];
    let fallback = endpoint
        .receive_bootstrap_pack(
            1,
            &response[..response_len],
            &mut [None; 12],
            &mut [0u8; 1024],
            &mut fallback_out,
            &mut FixedRng,
        )
        .unwrap()
        .expect("an inconsistent pack must retry with ordinary Bootstrap-Request");
    let fallback = Message::decode(fallback.bytes).unwrap();
    assert_eq!(fallback.code, method::POST);
    assert_eq!(fallback.option(option::URI_PATH), Some(&b"bs"[..]));
    assert_eq!(
        endpoint
            .client()
            .object(0)
            .unwrap()
            .read(Path::parse("/0/1/0").unwrap()),
        Ok(ResourceValue::Str("coaps://old.example"))
    );
    assert_eq!(
        endpoint.client().object(0).unwrap().instance_count(),
        2,
        "the failed replacement must not leave /0/2 behind"
    );
}

#[test]
fn bootstrap_finish_is_answered_before_registration_on_the_new_server_session() {
    use crate::objects::{ProvisionedSecurity, ProvisionedServer, PskCredentials};

    let credentials = PskCredentials::new(b"device", &[0x44; 32]).unwrap();
    let mut security: ProvisionedSecurity<2> = ProvisionedSecurity::new();
    security
        .insert_psk(0, "coaps://bootstrap.example:5684", true, None, credentials)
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
    let mut servers: ProvisionedServer<1> = ProvisionedServer::new();
    servers.insert(0, 42, 300, true, "U").unwrap();
    let mut objects: [&mut dyn Object; 2] = [&mut security, &mut servers];
    let client: Client<'_, '_, 1, 4> = Client::new(
        &mut objects,
        Policy {
            have_credentials: false,
            have_bootstrap_server_account: true,
            ..Policy::default()
        },
    );
    let mut endpoint: Endpoint<'_, '_, 1, 4> =
        Endpoint::new(client, "urn:example:bootstrap-finish");
    endpoint.add_server(sid(42)).unwrap();
    endpoint
        .handle(0, sid(42), Input::Start, &mut [0u8; 256], &mut FixedRng)
        .unwrap()
        .unwrap();

    assert_eq!(bootstrap_finish(&mut endpoint, 200), codes::CHANGED);
    assert_eq!(endpoint.state(sid(42)), Some(State::Registering));

    let mut register_buffer = [0u8; 512];
    let register = endpoint
        .poll(201, &mut register_buffer, &mut FixedRng)
        .unwrap()
        .expect("Register must follow the already-returned Bootstrap-Finish response");
    assert_eq!(register.destination, Destination::Server(sid(42)));
    let register = Message::decode(register.bytes).unwrap();
    assert_eq!(register.code, method::POST);
    assert_eq!(register.option(option::URI_PATH), Some(&b"rd"[..]));
}

#[cfg(feature = "cbor")]
#[test]
fn bootstrap_finish_refuses_missing_security_material_and_explicit_rollback_restores_it() {
    use crate::objects::{
        security_mode, BootstrapTransaction, ProvisionedSecurity, ProvisionedServer,
        ProvisioningError, PskCredentials,
    };
    use crate::senml::{SenmlEncoder, SenmlRecord};

    let credentials = PskCredentials::new(b"device", &[0x55; 32]).unwrap();
    let mut security: ProvisionedSecurity<2> = ProvisionedSecurity::new();
    security
        .insert_psk(0, "coaps://bootstrap.example:5684", true, None, credentials)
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
    let mut servers: ProvisionedServer<1> = ProvisionedServer::new();
    servers.insert(0, 42, 300, true, "U").unwrap();
    let transaction = BootstrapTransaction::begin(&security, &servers);

    {
        let mut objects: [&mut dyn Object; 2] = [&mut security, &mut servers];
        let client: Client<'_, '_, 1, 4> = Client::new(
            &mut objects,
            Policy {
                have_credentials: false,
                have_bootstrap_server_account: true,
                ..Policy::default()
            },
        );
        let mut endpoint: Endpoint<'_, '_, 1, 4> =
            Endpoint::new(client, "urn:example:bootstrap-rollback");
        endpoint.add_server(sid(42)).unwrap();
        endpoint
            .handle(0, sid(42), Input::Start, &mut [0u8; 256], &mut FixedRng)
            .unwrap()
            .unwrap();

        // Instance replacement deliberately omits mandatory Secret Key `/0/1/5`.
        let mut pack = [0u8; 512];
        let mut senml =
            SenmlEncoder::new(Path::parse("/0/1").unwrap(), None, 6, &mut pack).unwrap();
        for (path, value) in [
            (
                Path::parse("/0/1/0").unwrap(),
                ResourceValue::Str("coaps://replacement.example:5684"),
            ),
            (Path::parse("/0/1/1").unwrap(), ResourceValue::Bool(false)),
            (
                Path::parse("/0/1/2").unwrap(),
                ResourceValue::Int(security_mode::PSK),
            ),
            (
                Path::parse("/0/1/3").unwrap(),
                ResourceValue::Opaque(b"replacement"),
            ),
            (Path::parse("/0/1/4").unwrap(), ResourceValue::Opaque(&[])),
            (Path::parse("/0/1/10").unwrap(), ResourceValue::Int(42)),
        ] {
            senml
                .push(SenmlRecord {
                    path,
                    time: None,
                    value,
                })
                .unwrap();
        }
        let len = senml.finish().unwrap();
        assert_eq!(
            bootstrap_put(
                &mut endpoint,
                210,
                "/0/1",
                ContentFormat::SenmlCbor,
                &pack[..len],
            ),
            codes::CHANGED
        );
        assert_eq!(bootstrap_finish(&mut endpoint, 211), codes::NOT_ACCEPTABLE);
        assert_eq!(endpoint.state(sid(42)), Some(State::Bootstrapping));
    }

    assert_eq!(
        transaction.finish(&mut security, &mut servers),
        Err(ProvisioningError::MissingMandatoryResource {
            object: 0,
            instance: 1,
            resource: 5,
        })
    );
    assert_eq!(
        security.read(Path::parse("/0/1/0").unwrap()),
        Ok(ResourceValue::Str("coaps://server.example:5684"))
    );
    assert_eq!(
        security.read(Path::parse("/0/1/5").unwrap()),
        Err(Error::Unauthorized),
        "restored secret remains present but is never readable"
    );
    crate::objects::validate_server_accounts(&security, &servers).unwrap();
}

#[cfg(feature = "cbor")]
#[test]
fn bootstrap_write_accepts_object_instance_and_resource_depth_only_during_bootstrap() {
    use crate::objects::{security_mode, ProvisionedSecurity, ProvisionedServer, PskCredentials};
    use crate::senml::{SenmlEncoder, SenmlRecord};

    let mut security: ProvisionedSecurity<3> = ProvisionedSecurity::new();
    security
        .insert_psk(
            0,
            "coaps://bootstrap.example:5684",
            true,
            None,
            PskCredentials::new(b"bootstrap", &[0xa5; 32]).unwrap(),
        )
        .unwrap();
    let mut servers: ProvisionedServer<3> = ProvisionedServer::new();
    let mut objects: [&mut dyn Object; 2] = [&mut security, &mut servers];
    let client: Client<'_, '_, 1, 4> = Client::new(
        &mut objects,
        Policy {
            have_credentials: false,
            have_bootstrap_server_account: true,
            ..Policy::default()
        },
    );
    let mut endpoint: Endpoint<'_, '_, 1, 4> = Endpoint::new(client, "urn:example:bootstrap-write");
    endpoint.add_server(sid(42)).unwrap();
    endpoint
        .handle(0, sid(42), Input::Start, &mut [0u8; 512], &mut FixedRng)
        .unwrap()
        .unwrap();

    let identity = b"regular-device";
    let secret = [0x5a; 32];
    let mut security_pack = [0u8; 512];
    let mut senml =
        SenmlEncoder::new(Path::from_ids(&[0]).unwrap(), None, 7, &mut security_pack).unwrap();
    for (path, value) in [
        (
            Path::from_ids(&[0, 1, 0]).unwrap(),
            ResourceValue::Str("coaps://server.example:5684"),
        ),
        (
            Path::from_ids(&[0, 1, 1]).unwrap(),
            ResourceValue::Bool(false),
        ),
        (
            Path::from_ids(&[0, 1, 2]).unwrap(),
            ResourceValue::Int(security_mode::PSK),
        ),
        (
            Path::from_ids(&[0, 1, 3]).unwrap(),
            ResourceValue::Opaque(identity),
        ),
        (
            Path::from_ids(&[0, 1, 4]).unwrap(),
            ResourceValue::Opaque(&[]),
        ),
        (
            Path::from_ids(&[0, 1, 5]).unwrap(),
            ResourceValue::Opaque(&secret),
        ),
        (Path::from_ids(&[0, 1, 10]).unwrap(), ResourceValue::Int(42)),
    ] {
        senml
            .push(SenmlRecord {
                path,
                time: None,
                value,
            })
            .unwrap();
    }
    let security_len = senml.finish().unwrap();
    assert_eq!(
        bootstrap_put(
            &mut endpoint,
            100,
            "/0",
            ContentFormat::SenmlCbor,
            &security_pack[..security_len],
        ),
        codes::CHANGED
    );

    let mut server_pack = [0u8; 256];
    let mut senml =
        SenmlEncoder::new(Path::from_ids(&[1, 1]).unwrap(), None, 4, &mut server_pack).unwrap();
    for (path, value) in [
        (Path::from_ids(&[1, 1, 0]).unwrap(), ResourceValue::Int(42)),
        (Path::from_ids(&[1, 1, 1]).unwrap(), ResourceValue::Int(300)),
        (
            Path::from_ids(&[1, 1, 6]).unwrap(),
            ResourceValue::Bool(true),
        ),
        (Path::from_ids(&[1, 1, 7]).unwrap(), ResourceValue::Str("U")),
    ] {
        senml
            .push(SenmlRecord {
                path,
                time: None,
                value,
            })
            .unwrap();
    }
    let server_len = senml.finish().unwrap();
    assert_eq!(
        bootstrap_put(
            &mut endpoint,
            101,
            "/1/1",
            ContentFormat::SenmlCbor,
            &server_pack[..server_len],
        ),
        codes::CHANGED
    );
    assert_eq!(
        bootstrap_put(
            &mut endpoint,
            102,
            "/1/1/1",
            ContentFormat::PlainText,
            b"600",
        ),
        codes::CHANGED
    );
    assert_eq!(
        endpoint
            .client()
            .object(1)
            .unwrap()
            .read(Path::from_ids(&[1, 1, 1]).unwrap())
            .unwrap(),
        ResourceValue::Int(600)
    );

    endpoint
        .handle(
            200,
            sid(42),
            Input::BootstrapFinished,
            &mut [0u8; 512],
            &mut FixedRng,
        )
        .unwrap();
    assert_eq!(
        bootstrap_put(
            &mut endpoint,
            103,
            "/1/1/1",
            ContentFormat::PlainText,
            b"900",
        ),
        codes::UNAUTHORIZED
    );
}

#[test]
fn bootstrap_delete_targets_exact_instance_and_root_preserves_bootstrap_and_device() {
    use crate::objects::{
        Device as StandardDevice, ProvisionedSecurity, ProvisionedServer, PskCredentials,
    };

    let credentials = PskCredentials::new(b"device", &[0x33; 32]).unwrap();
    let mut security: ProvisionedSecurity<3> = ProvisionedSecurity::new();
    security
        .insert_psk(0, "coaps://bootstrap.example:5684", true, None, credentials)
        .unwrap();
    security
        .insert_psk(1, "coaps://one.example:5684", false, Some(42), credentials)
        .unwrap();
    security
        .insert_psk(2, "coaps://two.example:5684", false, Some(43), credentials)
        .unwrap();
    let mut servers: ProvisionedServer<3> = ProvisionedServer::new();
    servers.insert(1, 42, 300, true, "U").unwrap();
    servers.insert(2, 43, 300, true, "U").unwrap();
    let mut device = StandardDevice::new("slim2m", "probe", "bootstrap-delete");
    let mut objects: [&mut dyn Object; 3] = [&mut security, &mut servers, &mut device];
    let client: Client<'_, '_, 1, 4> = Client::new(
        &mut objects,
        Policy {
            have_credentials: false,
            have_bootstrap_server_account: true,
            ..Policy::default()
        },
    );
    let mut endpoint: Endpoint<'_, '_, 1, 4> =
        Endpoint::new(client, "urn:example:bootstrap-delete");
    endpoint.add_server(sid(42)).unwrap();
    endpoint
        .handle(0, sid(42), Input::Start, &mut [0u8; 512], &mut FixedRng)
        .unwrap();

    assert_eq!(
        bootstrap_delete_request(&mut endpoint, 200, Some("/1/1")),
        codes::DELETED
    );
    assert_eq!(endpoint.client().object(1).unwrap().instances(), &[2]);
    assert_eq!(
        endpoint.client().object(0).unwrap().instances(),
        &[0, 1, 2],
        "targeted /1 deletion must not delete its /0 peer implicitly"
    );

    assert_eq!(
        bootstrap_delete_request(&mut endpoint, 201, None),
        codes::DELETED
    );
    assert_eq!(
        endpoint.client().object(0).unwrap().instances(),
        &[0],
        "delete-all must preserve the bootstrap account"
    );
    assert!(endpoint.client().object(1).unwrap().instances().is_empty());
    assert_eq!(
        endpoint.client().object(3).unwrap().instances(),
        &[0],
        "delete-all must preserve the mandatory Device instance"
    );
}

#[cfg(feature = "cbor")]
#[test]
fn bootstrap_read_returns_server_object_and_refuses_device_object() {
    use crate::objects::{Device as StandardDevice, ProvisionedServer};

    let mut servers: ProvisionedServer<2> = ProvisionedServer::new();
    servers.insert(7, 42, 600, true, "UQ").unwrap();
    let mut device = StandardDevice::new("slim2m", "probe", "bootstrap-read");
    let mut objects: [&mut dyn Object; 2] = [&mut servers, &mut device];
    let client: Client<'_, '_, 1, 4> = Client::new(
        &mut objects,
        Policy {
            have_credentials: false,
            have_bootstrap_server_account: true,
            ..Policy::default()
        },
    );
    let mut endpoint: Endpoint<'_, '_, 1, 4> = Endpoint::new(client, "urn:example:bootstrap-read");
    endpoint.add_server(sid(42)).unwrap();
    endpoint
        .handle(0, sid(42), Input::Start, &mut [0u8; 512], &mut FixedRng)
        .unwrap();

    let mut request = [0u8; 128];
    let mut encoder = Encoder::new(&mut request, Type::Con, method::GET, 300, b"bsr").unwrap();
    encoder.uri_path(Path::parse("/1").unwrap()).unwrap();
    encoder
        .option_uint(option::ACCEPT, ContentFormat::SenmlCbor.id() as u32)
        .unwrap();
    let request_len = encoder.finish();
    let mut response = [0u8; 512];
    let emit = endpoint
        .receive_bootstrap(300, &request[..request_len], &mut response, &mut FixedRng)
        .unwrap()
        .unwrap();
    assert_eq!(emit.destination, Destination::Bootstrap);
    let response = Message::decode(emit.bytes).unwrap();
    assert_eq!(response.response_code(), codes::CONTENT);
    assert_eq!(
        response.option_uint(option::CONTENT_FORMAT),
        Some(ContentFormat::SenmlCbor.id() as u32)
    );
    let mut records = crate::senml::SenmlDecoder::new(response.payload).unwrap();
    let mut saw_short_id = false;
    let mut saw_binding = false;
    while let Some(record) = records.next_record().unwrap() {
        saw_short_id |= record.path == Path::parse("/1/7/0").unwrap()
            && matches!(
                record.value,
                crate::senml::SenmlValue::Signed(42) | crate::senml::SenmlValue::Unsigned(42)
            );
        saw_binding |= record.path == Path::parse("/1/7/7").unwrap()
            && record.value == crate::senml::SenmlValue::String("UQ");
    }
    records.finish().unwrap();
    assert!(saw_short_id, "Bootstrap-Read omitted Short Server ID");
    assert!(saw_binding, "Bootstrap-Read omitted Binding");

    let mut forbidden = [0u8; 64];
    let mut encoder = Encoder::new(&mut forbidden, Type::Con, method::GET, 301, b"bsr").unwrap();
    encoder.uri_path(Path::parse("/3").unwrap()).unwrap();
    let forbidden_len = encoder.finish();
    let mut response = [0u8; 128];
    let emit = endpoint
        .receive_bootstrap(
            301,
            &forbidden[..forbidden_len],
            &mut response,
            &mut FixedRng,
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        Message::decode(emit.bytes).unwrap().response_code(),
        codes::NOT_FOUND
    );
}

#[test]
fn bootstrap_discover_reports_live_accounts_with_required_ssid_and_uri_metadata() {
    use crate::link::LinkReader;
    use crate::objects::{
        Device as StandardDevice, ProvisionedSecurity, ProvisionedServer, PskCredentials,
    };

    let credentials = PskCredentials::new(b"device", &[0x44; 32]).unwrap();
    let mut security: ProvisionedSecurity<2> = ProvisionedSecurity::new();
    security
        .insert_psk(0, "coaps://bootstrap.example:5684", true, None, credentials)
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
    let mut servers: ProvisionedServer<2> = ProvisionedServer::new();
    servers.insert(7, 42, 600, true, "U").unwrap();
    let mut device = StandardDevice::new("slim2m", "probe", "bootstrap-discover");
    let mut objects: [&mut dyn Object; 3] = [&mut security, &mut servers, &mut device];
    let client: Client<'_, '_, 1, 4> = Client::new(
        &mut objects,
        Policy {
            have_credentials: false,
            have_bootstrap_server_account: true,
            ..Policy::default()
        },
    );
    let mut endpoint: Endpoint<'_, '_, 1, 4> =
        Endpoint::new(client, "urn:example:bootstrap-discover");
    endpoint.add_server(sid(42)).unwrap();
    endpoint
        .handle(0, sid(42), Input::Start, &mut [0u8; 512], &mut FixedRng)
        .unwrap();

    let mut request = [0u8; 64];
    let mut encoder = Encoder::new(&mut request, Type::Con, method::GET, 400, b"bsd").unwrap();
    encoder
        .option_uint(option::ACCEPT, ContentFormat::LinkFormat.id() as u32)
        .unwrap();
    let request_len = encoder.finish();
    let mut response = [0u8; 1024];
    let emit = endpoint
        .receive_bootstrap(400, &request[..request_len], &mut response, &mut FixedRng)
        .unwrap()
        .unwrap();
    let response = Message::decode(emit.bytes).unwrap();
    assert_eq!(response.response_code(), codes::CONTENT);
    let text = core::str::from_utf8(response.payload).unwrap();
    let mut saw_root = false;
    let mut saw_bootstrap = false;
    let mut saw_security = false;
    let mut saw_server = false;
    let mut saw_device = false;
    for link in LinkReader::new(text) {
        let link = link.unwrap();
        match link.target() {
            "/" => saw_root = link.param("lwm2m") == Some("1.2"),
            "/0/0" => {
                saw_bootstrap = link.ssid().is_none() && link.param("uri").is_none();
            }
            "/0/1" => {
                saw_security = link.ssid() == Some(42)
                    && link.param("uri") == Some("coaps://server.example:5684");
            }
            "/1/7" => {
                saw_server = link.ssid() == Some(42) && link.param("uri").is_none();
            }
            "/3/0" => saw_device = true,
            _ => {}
        }
    }
    assert!(saw_root && saw_bootstrap && saw_security && saw_server && saw_device);
}

#[test]
fn register_emits_object_versions_only_when_not_1_0() {
    let mut device = Device;
    let mut versioned = VersionedObject;
    let mut objects: [&mut dyn Object; 2] = [&mut device, &mut versioned];
    let client: Client<'_, '_, 1, 4> = Client::new(&mut objects, Policy::default());
    let mut ep: Endpoint<'_, '_, 1, 4> = Endpoint::new(client, "urn:example:versions");
    ep.add_server(sid(1)).unwrap();
    let mut out = [0u8; 512];
    let register = ep
        .handle(0, sid(1), Input::Start, &mut out, &mut FixedRng)
        .unwrap()
        .unwrap();
    let register = Message::decode(register.bytes).unwrap();
    let payload = core::str::from_utf8(register.payload).unwrap();
    assert!(payload.contains("</44>;ver=2.2"));
    assert!(payload.contains("</44/0>"));
    assert!(!payload.contains("</3>;ver="));
    assert!(payload.contains("</3/0>"));
}

#[test]
fn access_control_refuses_and_permits_all_seven_device_management_operations() {
    let mut object = AclOps {
        instances: [0, 0],
        len: 1,
        value: 1,
    };
    let mut objects: [&mut dyn Object; 1] = [&mut object];
    let client: Client<'_, '_, 2, 4> = Client::new(&mut objects, Policy::default());
    let mut acl = AclTable::<16>::new();
    acl.grant(Target::instance(2048, 0), sid(1), Rights::ALL)
        .unwrap();
    acl.grant(Target::object(2048), sid(1), Rights::ALL)
        .unwrap();
    let mut ep: Endpoint<'_, '_, 2, 4, AclTable<16>> =
        Endpoint::with_access_control(client, "urn:example:acl", acl);
    ep.add_server(sid(1)).unwrap();
    ep.add_server(sid(2)).unwrap();

    let operations = [
        (method::GET, "/2048/0/0", None, None, None, &b""[..]),
        (
            method::GET,
            "/2048/0",
            Some(ContentFormat::LinkFormat),
            None,
            None,
            &b""[..],
        ),
        (
            method::PUT,
            "/2048/0/0",
            None,
            None,
            Some(ContentFormat::PlainText),
            &b"7"[..],
        ),
        (
            method::PUT,
            "/2048/0/0",
            None,
            Some("pmin=1"),
            None,
            &b""[..],
        ),
        (method::POST, "/2048/0/1", None, None, None, &b""[..]),
    ];
    for (index, (method, path, accept, query, format, payload)) in
        operations.into_iter().enumerate()
    {
        assert_eq!(
            acl_request(
                &mut ep,
                sid(2),
                0x500 + index as u16 * 2,
                method,
                path,
                accept,
                query,
                format,
                payload,
            ),
            codes::UNAUTHORIZED
        );
        assert!(acl_request(
            &mut ep,
            sid(1),
            0x501 + index as u16 * 2,
            method,
            path,
            accept,
            query,
            format,
            payload,
        )
        .is_success());
    }

    assert_eq!(
        acl_request(
            &mut ep,
            sid(2),
            0x510,
            method::POST,
            "/2048",
            None,
            None,
            None,
            b"",
        ),
        codes::UNAUTHORIZED,
        "Create requires the object-level CREATE right"
    );
    assert_eq!(
        acl_request(
            &mut ep,
            sid(1),
            0x511,
            method::POST,
            "/2048",
            None,
            None,
            None,
            b"",
        ),
        codes::CREATED
    );
    assert_eq!(
        ep.access.owner(Target::instance(2048, 1)),
        Some(sid(1)),
        "Create must associate the new instance with its Access Control Owner"
    );

    ep.access
        .grant(Target::instance(2048, 1), sid(1), Rights::DELETE)
        .unwrap();
    assert_eq!(
        acl_request(
            &mut ep,
            sid(2),
            0x512,
            method::DELETE,
            "/2048/1",
            None,
            None,
            None,
            b"",
        ),
        codes::UNAUTHORIZED
    );
    assert_eq!(
        acl_request(
            &mut ep,
            sid(1),
            0x513,
            method::DELETE,
            "/2048/1",
            None,
            None,
            None,
            b"",
        ),
        codes::DELETED
    );
    assert_eq!(
        ep.access.rights(sid(1), Target::instance(2048, 1)),
        Rights::NONE,
        "Delete must discard the removed instance's ACL"
    );
}

#[test]
fn object_two_writes_share_enforcement_and_only_the_owner_may_write() {
    let store = AclStore::<8>::new();
    let protected = Target::instance(3, 0);
    store.set_owner(protected, sid(1)).unwrap();
    store.grant(protected, sid(2), Rights::READ).unwrap();

    let mut access_object = AccessControlObject::new(&store);
    let mut device = Device;
    let mut objects: [&mut dyn Object; 2] = [&mut access_object, &mut device];
    let client: Client<'_, '_, 2, 4> = Client::new(&mut objects, Policy::default());
    let mut ep: Endpoint<'_, '_, 2, 4, &AclStore<8>> =
        Endpoint::with_access_control(client, "urn:example:object-two", &store);
    ep.add_server(sid(1)).unwrap();
    ep.add_server(sid(2)).unwrap();

    assert_eq!(
        acl_request(
            &mut ep,
            sid(2),
            0x513,
            method::GET,
            "/2/0/0",
            None,
            None,
            None,
            b"",
        ),
        codes::CONTENT,
        "the shared ACL record is visible through Device Management"
    );
    assert_eq!(
        acl_request(
            &mut ep,
            sid(2),
            0x514,
            method::PUT,
            "/2/0/2/2",
            None,
            None,
            Some(ContentFormat::PlainText),
            b"3",
        ),
        codes::UNAUTHORIZED,
        "a non-owner cannot manage the Access Control Object Instance"
    );
    assert_eq!(store.rights(sid(2), protected), Rights::READ);

    assert_eq!(
        acl_request(
            &mut ep,
            sid(1),
            0x515,
            method::PUT,
            "/2/0/2/2",
            None,
            None,
            Some(ContentFormat::PlainText),
            b"3",
        ),
        codes::CHANGED
    );
    assert_eq!(
        store.rights(sid(2), protected),
        Rights::READ.union(Rights::WRITE),
        "the server-visible write and enforcement must use one store"
    );
    let object = ep.client().object(2).unwrap();
    assert_eq!(object.instance_count(), 1);
    assert_eq!(
        object.read(Path::parse("/2/0/0").unwrap()).unwrap(),
        ResourceValue::Int(3)
    );
    assert_eq!(
        object.read(Path::parse("/2/0/1").unwrap()).unwrap(),
        ResourceValue::Int(0)
    );
}

#[test]
fn observe_is_authorized_initially_and_cancelled_when_read_rights_are_revoked() {
    let value = Cell::new(1.0);
    let mut sensor = Sensor { value: &value };
    let mut objects: [&mut dyn Object; 1] = [&mut sensor];
    let client: Client<'_, '_, 1, 4> = Client::new(&mut objects, Policy::default());
    let mut ep: Endpoint<'_, '_, 1, 4, AclTable<4>> =
        Endpoint::with_access_control(client, "urn:example:acl-observe", AclTable::new());
    ep.add_server(sid(1)).unwrap();
    let path = Path::parse("/3303/0/5700").unwrap();

    let mut request_buf = [0u8; 128];
    let mut request =
        Encoder::new(&mut request_buf, Type::Con, method::GET, 0x520, b"denied").unwrap();
    request.option_uint(option::OBSERVE, 0).unwrap();
    request.uri_path(path).unwrap();
    let request_len = request.finish();
    let mut out = [0u8; 512];
    let response = ep
        .receive(
            1,
            sid(1),
            &request_buf[..request_len],
            &mut out,
            &mut FixedRng,
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        Message::decode(response.bytes).unwrap().response_code(),
        codes::UNAUTHORIZED
    );
    assert_eq!(ep.client().observation_count(), 0);

    ep.access
        .grant(Target::instance(3303, 0), sid(1), Rights::READ)
        .unwrap();
    let mut request =
        Encoder::new(&mut request_buf, Type::Con, method::GET, 0x521, b"allowed").unwrap();
    request.option_uint(option::OBSERVE, 0).unwrap();
    request.uri_path(path).unwrap();
    let request_len = request.finish();
    let response = ep
        .receive(
            2,
            sid(1),
            &request_buf[..request_len],
            &mut out,
            &mut FixedRng,
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        Message::decode(response.bytes)
            .unwrap()
            .option_uint(option::OBSERVE),
        Some(0)
    );
    assert_eq!(ep.client().observation_count(), 1);

    ep.access
        .grant(Target::instance(3303, 0), sid(1), Rights::NONE)
        .unwrap();
    value.set(2.0);
    let mut cursor = 0;
    assert!(
        ep.notify_changed(3, path, &mut cursor, &mut out, &mut FixedRng)
            .unwrap()
            .is_none(),
        "a revoked server must receive no notification"
    );
    assert_eq!(
        ep.client().observation_count(),
        0,
        "revocation cancels the stale observation"
    );
}

#[cfg(feature = "cbor")]
#[test]
fn send_reports_several_resources_retries_a_drop_and_accepts_2_04() {
    registered!(ep);
    let paths = [
        Path::parse("/3/0/0").unwrap(),
        Path::parse("/3/0/6/1").unwrap(),
    ];
    let mut out = [0u8; 512];
    let report = ep
        .send(20, sid(1), &paths, &mut out, &mut FixedRng)
        .unwrap()
        .unwrap();
    let report_len = report.bytes.len();
    let mut first_bytes = [0u8; 512];
    first_bytes[..report_len].copy_from_slice(report.bytes);
    let report = Message::decode(&first_bytes[..report_len]).unwrap();
    assert_eq!(report.code, method::POST);
    let mut uri = report
        .options()
        .filter_map(Result::ok)
        .filter(|(number, _)| *number == option::URI_PATH)
        .map(|(_, value)| value);
    assert_eq!(uri.next(), Some(&b"dp"[..]));
    assert_eq!(uri.next(), None);
    assert_eq!(
        report.option_uint(option::CONTENT_FORMAT),
        Some(ContentFormat::SenmlCbor.id() as u32)
    );
    let mut decoder = SenmlDecoder::new(report.payload).unwrap();
    assert_eq!(
        decoder.next_record().unwrap().unwrap().path,
        Path::parse("/3/0/0").unwrap()
    );
    assert_eq!(
        decoder.next_record().unwrap().unwrap().path,
        Path::parse("/3/0/6/1").unwrap()
    );
    assert_eq!(decoder.next_record().unwrap(), None);
    decoder.finish().unwrap();

    let due = ep.retransmit.wake_at().unwrap();
    let mut retry_out = [0u8; 512];
    let retry = ep
        .poll(due, &mut retry_out, &mut FixedRng)
        .unwrap()
        .expect("a dropped Send must be retried");
    assert_eq!(
        retry.bytes,
        &first_bytes[..report_len],
        "unchanged model must reproduce the same confirmable"
    );

    let mut response = [0u8; 64];
    let response_len = Encoder::respond(&mut response, &report, codes::CHANGED, 0)
        .unwrap()
        .finish();
    ep.receive(
        due + 1,
        sid(1),
        &response[..response_len],
        &mut [0u8; 64],
        &mut FixedRng,
    )
    .unwrap();
    assert!(ep.pending_send.is_none(), "2.04 completes Send");
}

#[cfg(feature = "cbor")]
#[test]
fn multi_record_send_preserves_distinct_timestamps() {
    registered!(ep);
    let records = [
        (Path::parse("/3/0/0").unwrap(), 1_700_000_000.0),
        (Path::parse("/3/0/6/1").unwrap(), 1_700_000_123.0),
    ];
    let mut out = [0u8; 512];
    let report = ep
        .send_timestamped(20, sid(1), &records, &mut out, &mut FixedRng)
        .unwrap()
        .unwrap();
    let report = Message::decode(report.bytes).unwrap();
    let mut decoder = SenmlDecoder::new(report.payload).unwrap();
    let first = decoder.next_record().unwrap().unwrap();
    let second = decoder.next_record().unwrap().unwrap();
    assert_eq!(first.path, records[0].0);
    assert_eq!(first.time, Some(records[0].1));
    assert_eq!(second.path, records[1].0);
    assert_eq!(second.time, Some(records[1].1));
    assert_eq!(decoder.next_record().unwrap(), None);
    decoder.finish().unwrap();
}

#[test]
fn send_is_suppressed_by_the_matching_server_objects_mute_resource() {
    let mut server = MuteServer { muted: true };
    let mut device = Device;
    let mut objects: [&mut dyn Object; 2] = [&mut server, &mut device];
    let client: Client<'_, '_, 1, 4> = Client::new(&mut objects, Policy::default());
    let mut ep: Endpoint<'_, '_, 1, 4> = Endpoint::new(client, "urn:example:muted");
    ep.add_server(sid(1)).unwrap();
    let mut register_out = [0u8; 512];
    let register = ep
        .handle(0, sid(1), Input::Start, &mut register_out, &mut FixedRng)
        .unwrap()
        .unwrap();
    let mut register_bytes = [0u8; 512];
    register_bytes[..register.bytes.len()].copy_from_slice(register.bytes);
    let register = Message::decode(&register_bytes[..register.bytes.len()]).unwrap();
    let mut accepted = [0u8; 128];
    let accepted_len = register_response(&mut accepted, &register);
    ep.receive(
        1,
        sid(1),
        &accepted[..accepted_len],
        &mut [0u8; 512],
        &mut FixedRng,
    )
    .unwrap();

    assert!(ep
        .send(
            2,
            sid(1),
            &[Path::parse("/3/0/0").unwrap()],
            &mut [0u8; 512],
            &mut FixedRng,
        )
        .unwrap()
        .is_none());
    assert!(ep.pending_send.is_none());
}

#[test]
fn profile_id_round_trips_at_1_2_and_is_omitted_after_1_1_fallback() {
    endpoint!(ep);
    ep.set_profile_id(Some("6:1234abcd")).unwrap();
    assert_eq!(ep.set_profile_id(Some("6:NOT-HEX")), Err(Error::Malformed));
    let mut first_out = [0u8; 512];
    let first = ep
        .handle(0, sid(1), Input::Start, &mut first_out, &mut FixedRng)
        .unwrap()
        .unwrap();
    let first_len = first.bytes.len();
    let mut first_bytes = [0u8; 512];
    first_bytes[..first_len].copy_from_slice(first.bytes);
    let first = Message::decode(&first_bytes[..first_len]).unwrap();
    assert!(first
        .options()
        .flatten()
        .any(|(number, value)| { number == option::URI_QUERY && value == b"lwm2m=1.2" }));
    assert!(first
        .options()
        .flatten()
        .any(|(number, value)| number == option::URI_QUERY && value == b"pid=6:1234abcd"));

    let mut mismatch = [0u8; 64];
    let n = Encoder::respond(&mut mismatch, &first, codes::PRECONDITION_FAILED, 0)
        .unwrap()
        .finish();
    let mut second_out = [0u8; 512];
    let second = ep
        .receive(10, sid(1), &mismatch[..n], &mut second_out, &mut FixedRng)
        .unwrap()
        .expect("4.12 at 1.2 must retry immediately at 1.1");
    let second_len = second.bytes.len();
    let mut second_bytes = [0u8; 512];
    second_bytes[..second_len].copy_from_slice(second.bytes);
    let second = Message::decode(&second_bytes[..second_len]).unwrap();
    let mut saw_1_1 = false;
    for (number, value) in second.options().flatten() {
        if number == option::URI_QUERY {
            saw_1_1 |= value == b"lwm2m=1.1";
            assert!(
                !value.starts_with(b"pid="),
                "Profile ID is a 1.2-only Register parameter"
            );
        }
    }
    assert!(saw_1_1);

    let mut accepted = [0u8; 128];
    let n = register_response(&mut accepted, &second);
    let mut out = [0u8; 512];
    ep.receive(20, sid(1), &accepted[..n], &mut out, &mut FixedRng)
        .unwrap();
    assert_eq!(ep.state(sid(1)), Some(State::Registered));
}

#[cfg(feature = "cbor")]
#[test]
fn alternate_path_is_registered_routed_and_used_in_senml_names() {
    endpoint!(ep);
    ep.set_alternate_path("/lwm2m").unwrap();
    for malformed in ["/", "/123", "/lwm2m/42", "lwm2m", "/lwm2m/"] {
        assert_eq!(validate_alternate_path(malformed), Err(Error::Malformed));
    }

    let mut register_out = [0u8; 512];
    let register = ep
        .handle(0, sid(1), Input::Start, &mut register_out, &mut FixedRng)
        .unwrap()
        .unwrap();
    let mut register_bytes = [0u8; 512];
    register_bytes[..register.bytes.len()].copy_from_slice(register.bytes);
    let register = Message::decode(&register_bytes[..register.bytes.len()]).unwrap();
    let links = core::str::from_utf8(register.payload).unwrap();
    assert!(links.starts_with(r#"</lwm2m>;rt="oma.lwm2m","#));
    assert!(links.contains("</lwm2m/3/0>"));
    assert!(!links.contains("</3/0>"));

    let mut accepted = [0u8; 64];
    let accepted_len = register_response(&mut accepted, &register);
    ep.receive(
        1,
        sid(1),
        &accepted[..accepted_len],
        &mut [0u8; 128],
        &mut FixedRng,
    )
    .unwrap();

    let mut request_bytes = [0u8; 96];
    let mut request = Encoder::new(&mut request_bytes, Type::Con, method::GET, 91, b"alt").unwrap();
    for segment in ["lwm2m", "3", "0", "0"] {
        request.option_str(option::URI_PATH, segment).unwrap();
    }
    request
        .option_uint(option::ACCEPT, ContentFormat::SenmlCbor.id() as u32)
        .unwrap();
    let request_len = request.finish();
    let mut response_out = [0u8; 512];
    let response = ep
        .receive(
            2,
            sid(1),
            &request_bytes[..request_len],
            &mut response_out,
            &mut FixedRng,
        )
        .unwrap()
        .unwrap();
    let response = Message::decode(response.bytes).unwrap();
    assert_eq!(response.response_code(), codes::CONTENT);
    let mut decoder = SenmlDecoder::new_prefixed(response.payload, "/lwm2m").unwrap();
    assert_eq!(
        decoder.next_record().unwrap().unwrap().path,
        Path::parse("/3/0/0").unwrap()
    );
    decoder.finish().unwrap();

    let mut unprefixed = [0u8; 64];
    let mut request = Encoder::new(&mut unprefixed, Type::Con, method::GET, 92, b"bare").unwrap();
    request.uri_path(Path::parse("/3/0/0").unwrap()).unwrap();
    let len = request.finish();
    let mut not_found_out = [0u8; 128];
    let response = ep
        .receive(
            3,
            sid(1),
            &unprefixed[..len],
            &mut not_found_out,
            &mut FixedRng,
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        Message::decode(response.bytes).unwrap().response_code(),
        codes::NOT_FOUND
    );
}

#[test]
fn queue_mode_registers_sleeps_wakes_with_update_then_receives_queued_work() {
    let mut device = Device;
    let mut server_object = Server1;
    let mut objects: [&mut dyn Object; 2] = [&mut server_object, &mut device];
    let policy = Policy {
        queue_mode: true,
        ..Policy::default()
    };
    let client: Client<'_, '_, 1, 4> = Client::new(&mut objects, policy);
    let mut ep: Endpoint<'_, '_, 1, 4> = Endpoint::new(client, "urn:example:queue-client");
    ep.add_server(sid(1)).unwrap();

    let mut register_out = [0u8; 512];
    let register = ep
        .handle(0, sid(1), Input::Start, &mut register_out, &mut FixedRng)
        .unwrap()
        .unwrap();
    let mut register_bytes = [0u8; 512];
    register_bytes[..register.bytes.len()].copy_from_slice(register.bytes);
    let register = Message::decode(&register_bytes[..register.bytes.len()]).unwrap();
    assert!(register
        .options()
        .flatten()
        .any(|(number, value)| { number == option::URI_QUERY && value == b"Q" }));

    let mut accepted = [0u8; 64];
    let accepted_len = register_response(&mut accepted, &register);
    ep.receive(
        1,
        sid(1),
        &accepted[..accepted_len],
        &mut [0u8; 128],
        &mut FixedRng,
    )
    .unwrap();
    assert_eq!(ep.queue_awake_until(sid(1)), Some(1 + MAX_TRANSMIT_WAIT_MS));
    assert!(ep.queue_is_awake(sid(1), MAX_TRANSMIT_WAIT_MS));
    assert!(!ep.queue_is_awake(sid(1), 1 + MAX_TRANSMIT_WAIT_MS));

    // The server retains this request while the client is offline. Waking does not
    // fabricate a client-side queue: it first announces availability with Update.
    let mut queued = [0u8; 64];
    let mut request = Encoder::new(&mut queued, Type::Con, method::GET, 77, b"queued").unwrap();
    request.uri_path(Path::parse("/3/0/0").unwrap()).unwrap();
    let queued_len = request.finish();

    let wake_at = 200_000;
    let mut update_out = [0u8; 256];
    let update = ep
        .wake_queue(wake_at, sid(1), &mut update_out, &mut FixedRng)
        .unwrap()
        .unwrap();
    let mut update_bytes = [0u8; 256];
    update_bytes[..update.bytes.len()].copy_from_slice(update.bytes);
    let update = Message::decode(&update_bytes[..update.bytes.len()]).unwrap();
    assert_eq!(update.ty, Type::Con);
    assert_eq!(update.code, method::POST);
    assert_eq!(ep.state(sid(1)), Some(State::Updating));
    assert_eq!(
        ep.queue_awake_until(sid(1)),
        Some(wake_at + MAX_TRANSMIT_WAIT_MS)
    );

    let mut changed = [0u8; 64];
    let changed_len = Encoder::respond(&mut changed, &update, codes::CHANGED, 0)
        .unwrap()
        .finish();
    ep.receive(
        wake_at + 1,
        sid(1),
        &changed[..changed_len],
        &mut [0u8; 128],
        &mut FixedRng,
    )
    .unwrap();
    assert_eq!(ep.state(sid(1)), Some(State::Registered));

    let mut response_out = [0u8; 256];
    let response = ep
        .receive(
            wake_at + 2,
            sid(1),
            &queued[..queued_len],
            &mut response_out,
            &mut FixedRng,
        )
        .unwrap()
        .expect("server releases queued request after the wake Update");
    assert_eq!(
        Message::decode(response.bytes).unwrap().response_code(),
        codes::CONTENT
    );
    assert_eq!(
        ep.queue_awake_until(sid(1)),
        Some(wake_at + 2 + MAX_TRANSMIT_WAIT_MS)
    );
}

#[test]
fn two_servers_register_retry_and_observe_independently() {
    let mut device = Device;
    let mut objects: [&mut dyn Object; 1] = [&mut device];
    let client: Client<'_, '_, 2, 4> = Client::new(&mut objects, Policy::default());
    let mut ep: Endpoint<'_, '_, 2, 4> = Endpoint::new(client, "urn:example:two-servers");
    ep.add_server(sid(1)).unwrap();
    ep.add_server(sid(2)).unwrap();
    ep.set_lifetime(sid(1), 1_000).unwrap();
    ep.set_lifetime(sid(2), 200).unwrap();

    let mut first_out = [0u8; 512];
    let first = ep
        .handle(0, sid(1), Input::Start, &mut first_out, &mut FixedRng)
        .unwrap()
        .unwrap();
    let mut first_bytes = [0u8; 512];
    first_bytes[..first.bytes.len()].copy_from_slice(first.bytes);
    let first = Message::decode(&first_bytes[..first.bytes.len()]).unwrap();
    assert!(first
        .options()
        .flatten()
        .any(|(number, value)| number == option::URI_QUERY && value == b"lt=1000"));

    let mut second_out = [0u8; 512];
    let second = ep
        .handle(0, sid(2), Input::Start, &mut second_out, &mut FixedRng)
        .unwrap()
        .unwrap();
    let mut second_bytes = [0u8; 512];
    second_bytes[..second.bytes.len()].copy_from_slice(second.bytes);
    let second = Message::decode(&second_bytes[..second.bytes.len()]).unwrap();
    assert!(second
        .options()
        .flatten()
        .any(|(number, value)| number == option::URI_QUERY && value == b"lt=200"));

    let mut accepted = [0u8; 128];
    let accepted_len = register_response(&mut accepted, &first);
    ep.receive(
        1,
        sid(1),
        &accepted[..accepted_len],
        &mut [0u8; 512],
        &mut FixedRng,
    )
    .unwrap();
    let mut rejected = [0u8; 64];
    let rejected_len = Encoder::respond(&mut rejected, &second, codes::BAD_REQUEST, 0)
        .unwrap()
        .finish();
    ep.receive(
        1,
        sid(2),
        &rejected[..rejected_len],
        &mut [0u8; 512],
        &mut FixedRng,
    )
    .unwrap();
    assert_eq!(ep.state(sid(1)), Some(State::Registered));
    assert_eq!(ep.state(sid(2)), Some(State::Registering));
    assert_eq!(ep.client().lifetime_s(sid(1)), Some(1_000));
    assert_eq!(ep.client().lifetime_s(sid(2)), Some(200));

    let retry_at = ep
        .registrations
        .iter()
        .flatten()
        .find(|registration| registration.server == sid(2))
        .and_then(|registration| registration.wake_at)
        .unwrap();
    let mut retry_out = [0u8; 512];
    let retry = ep
        .poll(retry_at, &mut retry_out, &mut FixedRng)
        .unwrap()
        .unwrap();
    assert_eq!(retry.destination, Destination::Server(sid(2)));
    let mut retry_bytes = [0u8; 512];
    retry_bytes[..retry.bytes.len()].copy_from_slice(retry.bytes);
    let retry = Message::decode(&retry_bytes[..retry.bytes.len()]).unwrap();
    let accepted_len = register_response(&mut accepted, &retry);
    ep.receive(
        retry_at + 1,
        sid(2),
        &accepted[..accepted_len],
        &mut [0u8; 512],
        &mut FixedRng,
    )
    .unwrap();
    assert_eq!(ep.state(sid(1)), Some(State::Registered));
    assert_eq!(ep.state(sid(2)), Some(State::Registered));

    // The same peer-local Message ID and token are valid on both transports. Per-server
    // deduplication must let both requests establish their own observation.
    let mut observe_buf = [0u8; 128];
    let mut observe =
        Encoder::new(&mut observe_buf, Type::Con, method::GET, 0x600, b"same").unwrap();
    observe.option_uint(option::OBSERVE, 0).unwrap();
    observe.uri_path(Path::parse("/3/0/0").unwrap()).unwrap();
    let observe_len = observe.finish();
    ep.receive(
        retry_at + 2,
        sid(1),
        &observe_buf[..observe_len],
        &mut [0u8; 512],
        &mut FixedRng,
    )
    .unwrap();
    ep.receive(
        retry_at + 2,
        sid(2),
        &observe_buf[..observe_len],
        &mut [0u8; 512],
        &mut FixedRng,
    )
    .unwrap();
    assert_eq!(ep.client().observation_count_for(sid(1)), 1);
    assert_eq!(ep.client().observation_count_for(sid(2)), 1);

    let mut cancel_buf = [0u8; 128];
    let mut cancel = Encoder::new(&mut cancel_buf, Type::Con, method::GET, 0x601, b"same").unwrap();
    cancel.option_uint(option::OBSERVE, 1).unwrap();
    cancel.uri_path(Path::parse("/3/0/0").unwrap()).unwrap();
    let cancel_len = cancel.finish();
    ep.receive(
        retry_at + 3,
        sid(2),
        &cancel_buf[..cancel_len],
        &mut [0u8; 512],
        &mut FixedRng,
    )
    .unwrap();
    assert_eq!(ep.client().observation_count_for(sid(1)), 1);
    assert_eq!(ep.client().observation_count_for(sid(2)), 0);
}

#[test]
fn registration_priority_orders_three_provisioned_servers() {
    let mut device = Device;
    let mut objects: [&mut dyn Object; 1] = [&mut device];
    let client: Client<'_, '_, 3, 1> = Client::new(&mut objects, Policy::default());
    let mut ep: Endpoint<'_, '_, 3, 1> = Endpoint::new(client, "urn:example:priority");
    for server in [sid(1), sid(2), sid(3)] {
        ep.add_server(server).unwrap();
    }
    ep.set_registration_priority(sid(1), Some(30)).unwrap();
    ep.set_registration_priority(sid(2), Some(10)).unwrap();
    ep.set_registration_priority(sid(3), Some(20)).unwrap();

    for (index, expected) in [sid(2), sid(3), sid(1)].into_iter().enumerate() {
        let mut out = [0u8; 512];
        let register = ep
            .start_next_registration(index as Millis * 10, &mut out, &mut FixedRng)
            .unwrap()
            .expect("one ordered server remains");
        assert_eq!(register.destination, Destination::Server(expected));
        let mut bytes = [0u8; 512];
        bytes[..register.bytes.len()].copy_from_slice(register.bytes);
        let register = Message::decode(&bytes[..register.bytes.len()]).unwrap();
        let mut response = [0u8; 64];
        let response_len = register_response(&mut response, &register);
        ep.receive(
            index as Millis * 10 + 1,
            expected,
            &response[..response_len],
            &mut [0u8; 128],
            &mut FixedRng,
        )
        .unwrap();
    }
    assert!(ep
        .start_next_registration(100, &mut [0u8; 128], &mut FixedRng)
        .unwrap()
        .is_none());
}

#[test]
fn a_source_address_change_re_registers_only_in_nosec() {
    registered!(ep);
    assert!(ep
        .local_address_changed(
            20,
            sid(1),
            TransportSecurity::Dtls,
            &mut [0u8; 512],
            &mut FixedRng,
        )
        .unwrap()
        .is_none());
    assert_eq!(ep.state(sid(1)), Some(State::Registered));

    let mut out = [0u8; 512];
    let register = ep
        .local_address_changed(
            21,
            sid(1),
            TransportSecurity::NoSec,
            &mut out,
            &mut FixedRng,
        )
        .unwrap()
        .expect("NoSec address change requires a fresh Register");
    let register = Message::decode(register.bytes).unwrap();
    assert_eq!(register.code, method::POST);
    assert!(register
        .options()
        .flatten()
        .any(|(number, value)| number == option::URI_PATH && value == b"rd"));
    assert_eq!(ep.state(sid(1)), Some(State::Registering));
}

#[test]
fn udp_request_response_stays_on_current_session() {
    registered!(ep);

    let mut request_buf = [0u8; 128];
    let mut enc = Encoder::new(&mut request_buf, Type::Con, method::GET, 0x40, b"t").unwrap();
    enc.uri_path(Path::parse("/3/0/0").unwrap()).unwrap();
    let n = enc.finish();

    let mut out = [0u8; 512];
    let emit = ep
        .receive(20, sid(1), &request_buf[..n], &mut out, &mut FixedRng)
        .unwrap()
        .expect("a request must be answered");

    assert_eq!(emit.destination, Destination::Server(sid(1)));
    let response = Message::decode(emit.bytes).unwrap();
    assert_eq!(response.ty, Type::Ack, "piggybacked on the CON");
    assert_eq!(response.response_code(), codes::CONTENT);
    assert_eq!(response.token, b"t");
    assert_eq!(response.payload, b"slim2m");
    assert_eq!(
        response.option_uint(option::CONTENT_FORMAT),
        Some(ContentFormat::PlainText.id() as u32)
    );
}

#[test]
fn binding_change_does_not_switch_current_session() {
    binding_endpoint!(ep, server_binding, preferred);
    assert_eq!(register_binding_endpoint(&mut ep), Binding::Tcp);
    preferred.set(Some("U"));
    server_binding.set("U");

    let mut out = [0u8; 256];
    let update = ep
        .handle(150_001, sid(1), Input::Timeout, &mut out, &mut FixedRng)
        .unwrap()
        .unwrap();
    assert_eq!(update.binding, Binding::Tcp);
    assert_eq!(ep.current_binding(sid(1)), Some(Binding::Tcp));
}

#[test]
fn binding_change_is_used_by_next_session() {
    binding_endpoint!(ep, server_binding, preferred);
    assert_eq!(register_binding_endpoint(&mut ep), Binding::Tcp);
    preferred.set(Some("U"));
    server_binding.set("U");

    let mut out = [0u8; 512];
    let register = ep
        .handle(2, sid(1), Input::TransportLost, &mut out, &mut FixedRng)
        .unwrap()
        .unwrap();
    assert_eq!(register.binding, Binding::Udp);
    assert_eq!(ep.current_binding(sid(1)), Some(Binding::Udp));
    assert!(Message::decode(register.bytes)
        .unwrap()
        .options()
        .flatten()
        .any(|(number, value)| number == option::URI_QUERY && value == b"b=U"));
}

#[test]
fn binding_change_does_not_reregister() {
    binding_endpoint!(ep, server_binding, preferred);
    register_binding_endpoint(&mut ep);
    preferred.set(Some("U"));
    server_binding.set("U");

    assert_eq!(ep.state(sid(1)), Some(State::Registered));
    assert_eq!(ep.current_binding(sid(1)), Some(Binding::Tcp));
    assert!(ep
        .poll(2, &mut [0u8; 256], &mut FixedRng)
        .unwrap()
        .is_none());
    assert_eq!(ep.state(sid(1)), Some(State::Registered));
}

#[test]
fn update_trigger_uses_supported_override() {
    binding_endpoint!(ep, _server_binding, preferred);
    preferred.set(Some("U"));
    assert_eq!(register_binding_endpoint(&mut ep), Binding::Udp);

    for (id, argument, expected) in [(800, "0='N'", None), (801, "0='T'", Some(Binding::Tcp))] {
        let mut request = [0u8; 96];
        let mut encoder =
            Encoder::new(&mut request, Type::Con, method::POST, id, b"override").unwrap();
        encoder.uri_path(Path::parse("/1/0/8").unwrap()).unwrap();
        encoder.payload(argument.as_bytes()).unwrap();
        let request_len = encoder.finish();
        let mut out = [0u8; 192];
        let response = ep
            .receive(
                10 + id as Millis,
                sid(1),
                &request[..request_len],
                &mut out,
                &mut FixedRng,
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            Message::decode(response.bytes).unwrap().response_code(),
            codes::CHANGED
        );
        assert_eq!(ep.take_transport_replacement(sid(1)).unwrap(), expected);
    }
}

#[cfg(feature = "objects")]
#[test]
fn server_lifetime_write_and_update_trigger_each_emit_registration_update() {
    use crate::objects::{Device as StandardDevice, Server as StandardServer};

    let mut server_object = StandardServer::new(1, 300);
    let mut device = StandardDevice::new("slim2m", "test", "server-object");
    let mut objects: [&mut dyn Object; 2] = [&mut server_object, &mut device];
    let client: Client<'_, '_, 1, 1> = Client::new(&mut objects, Policy::default());
    let mut ep: Endpoint<'_, '_, 1, 1> = Endpoint::new(client, "urn:example:server-object");
    ep.add_server(sid(1)).unwrap();

    let mut register_out = [0u8; 512];
    let register = ep
        .handle(0, sid(1), Input::Start, &mut register_out, &mut FixedRng)
        .unwrap()
        .unwrap();
    let mut register_bytes = [0u8; 512];
    register_bytes[..register.bytes.len()].copy_from_slice(register.bytes);
    let register = Message::decode(&register_bytes[..register.bytes.len()]).unwrap();
    let mut accepted = [0u8; 64];
    let accepted_len = register_response(&mut accepted, &register);
    ep.receive(
        1,
        sid(1),
        &accepted[..accepted_len],
        &mut [0u8; 128],
        &mut FixedRng,
    )
    .unwrap();

    let mut write = [0u8; 96];
    let mut encoder = Encoder::new(&mut write, Type::Con, method::PUT, 820, b"lt").unwrap();
    encoder.uri_path(Path::parse("/1/0/1").unwrap()).unwrap();
    encoder.payload(b"600").unwrap();
    let write_len = encoder.finish();
    let mut response = [0u8; 128];
    let changed = ep
        .receive(2, sid(1), &write[..write_len], &mut response, &mut FixedRng)
        .unwrap()
        .unwrap();
    assert_eq!(
        Message::decode(changed.bytes).unwrap().response_code(),
        codes::CHANGED
    );
    assert_eq!(ep.client().lifetime_s(sid(1)), Some(600));

    let mut update_out = [0u8; 256];
    let update = ep
        .poll(3, &mut update_out, &mut FixedRng)
        .unwrap()
        .expect("lifetime change must schedule an Update after the Write response");
    let mut update_bytes = [0u8; 256];
    update_bytes[..update.bytes.len()].copy_from_slice(update.bytes);
    let update = Message::decode(&update_bytes[..update.bytes.len()]).unwrap();
    assert!(update
        .options()
        .flatten()
        .any(|(number, value)| number == option::URI_QUERY && value == b"lt=600"));

    let mut update_accepted = [0u8; 64];
    let update_accepted_len = Encoder::respond(&mut update_accepted, &update, codes::CHANGED, 0)
        .unwrap()
        .finish();
    ep.receive(
        4,
        sid(1),
        &update_accepted[..update_accepted_len],
        &mut [0u8; 128],
        &mut FixedRng,
    )
    .unwrap();

    let mut trigger = [0u8; 64];
    let mut encoder = Encoder::new(&mut trigger, Type::Con, method::POST, 821, b"trigger").unwrap();
    encoder.uri_path(Path::parse("/1/0/8").unwrap()).unwrap();
    let trigger_len = encoder.finish();
    ep.receive(
        5,
        sid(1),
        &trigger[..trigger_len],
        &mut [0u8; 128],
        &mut FixedRng,
    )
    .unwrap();
    assert!(
        ep.poll(6, &mut [0u8; 256], &mut FixedRng)
            .unwrap()
            .is_some(),
        "executing /1/0/8 must produce Action::SendUpdate after its response"
    );
}

#[cfg(feature = "objects")]
#[test]
fn authorized_server_bootstrap_trigger_responds_before_bootstrap_request() {
    use crate::objects::{Device as StandardDevice, Server as StandardServer};

    let mut server_object = StandardServer::new(1, 300);
    let mut device = StandardDevice::new("slim2m", "test", "bootstrap-trigger");
    let mut objects: [&mut dyn Object; 2] = [&mut server_object, &mut device];
    let client: Client<'_, '_, 1, 1> = Client::new(
        &mut objects,
        Policy {
            have_bootstrap_server_account: true,
            ..Policy::default()
        },
    );
    let mut endpoint: Endpoint<'_, '_, 1, 1> =
        Endpoint::new(client, "urn:example:bootstrap-trigger");
    endpoint.add_server(sid(1)).unwrap();

    let mut register_out = [0u8; 512];
    let register = endpoint
        .handle(0, sid(1), Input::Start, &mut register_out, &mut FixedRng)
        .unwrap()
        .unwrap();
    let register = Message::decode(register.bytes).unwrap();
    let mut accepted = [0u8; 64];
    let accepted_len = register_response(&mut accepted, &register);
    endpoint
        .receive(
            1,
            sid(1),
            &accepted[..accepted_len],
            &mut [0u8; 128],
            &mut FixedRng,
        )
        .unwrap();

    let mut request = [0u8; 96];
    let mut encoder = Encoder::new(&mut request, Type::Con, method::POST, 830, b"bst").unwrap();
    encoder.uri_path(Path::parse("/1/0/9").unwrap()).unwrap();
    let request_len = encoder.finish();
    let mut response = [0u8; 128];
    let changed = endpoint
        .receive(
            2,
            sid(1),
            &request[..request_len],
            &mut response,
            &mut FixedRng,
        )
        .unwrap()
        .unwrap();
    assert_eq!(changed.destination, Destination::Server(sid(1)));
    assert_eq!(
        Message::decode(changed.bytes).unwrap().response_code(),
        codes::CHANGED
    );

    let mut bootstrap_out = [0u8; 256];
    let bootstrap = endpoint
        .poll(3, &mut bootstrap_out, &mut FixedRng)
        .unwrap()
        .expect("Bootstrap-Request must follow the Execute response");
    assert_eq!(bootstrap.destination, Destination::Bootstrap);
    let bootstrap = Message::decode(bootstrap.bytes).unwrap();
    assert_eq!(bootstrap.code, method::POST);
    assert_eq!(bootstrap.option(option::URI_PATH), Some(&b"bs"[..]));
}

#[test]
fn different_override_replaces_transport_session() {
    binding_endpoint!(ep, _server_binding, preferred);
    preferred.set(Some("U"));
    register_binding_endpoint(&mut ep);

    let mut request = [0u8; 96];
    let mut encoder = Encoder::new(&mut request, Type::Con, method::POST, 810, b"switch").unwrap();
    encoder.uri_path(Path::parse("/1/0/8").unwrap()).unwrap();
    encoder.payload(b"0='T'").unwrap();
    let request_len = encoder.finish();
    let mut out = [0u8; 192];
    let response = ep
        .receive(20, sid(1), &request[..request_len], &mut out, &mut FixedRng)
        .unwrap()
        .unwrap();
    assert_eq!(
        response.binding,
        Binding::Udp,
        "the Execute response belongs to the old current session"
    );
    assert_eq!(ep.current_binding(sid(1)), Some(Binding::Udp));
    assert_eq!(
        ep.take_transport_replacement(sid(1)).unwrap(),
        Some(Binding::Tcp)
    );
    assert_eq!(ep.current_binding(sid(1)), Some(Binding::Tcp));
    assert_eq!(
        ep.state(sid(1)),
        Some(State::Registered),
        "switching the session does not discard the registration"
    );
}

#[cfg(feature = "objects")]
#[test]
fn server_binding_without_u_still_allows_udp() {
    let mut server_object = crate::objects::Server::new(1, 300);
    server_object.binding = "T";
    let mut device = Device;
    let mut objects: [&mut dyn Object; 2] = [&mut server_object, &mut device];
    let client: Client<'_, '_, 1, 4> = Client::new(&mut objects, Policy::default());
    let mut ep: Endpoint<'_, '_, 1, 4> = Endpoint::new(client, "urn:example:udp-fallback");
    ep.add_server(sid(1)).unwrap();

    let mut out = [0u8; 512];
    let register = ep
        .handle(0, sid(1), Input::Start, &mut out, &mut FixedRng)
        .unwrap()
        .unwrap();
    let register = Message::decode(register.bytes).unwrap();
    assert!(register
        .options()
        .flatten()
        .any(|(number, value)| { number == option::URI_QUERY && value == b"b=U" }));
}

#[cfg(feature = "cbor")]
#[test]
fn read_composite_merges_paths_and_omits_missing_values() {
    registered!(ep);
    // [{n:"/3/0/0"}, {n:"/3/0/6/1"}, {n:"/9/0/0"}]
    let payload = [
        0x83, 0xa1, 0x00, 0x66, b'/', b'3', b'/', b'0', b'/', b'0', 0xa1, 0x00, 0x68, b'/', b'3',
        b'/', b'0', b'/', b'6', b'/', b'1', 0xa1, 0x00, 0x66, b'/', b'9', b'/', b'0', b'/', b'0',
    ];
    let mut request_buf = [0u8; 128];
    let mut request =
        Encoder::new(&mut request_buf, Type::Con, method::FETCH, 0x45, b"com").unwrap();
    request
        .option_uint(
            option::CONTENT_FORMAT,
            ContentFormat::SenmlEtchCbor.id() as u32,
        )
        .unwrap();
    request
        .option_uint(option::ACCEPT, ContentFormat::SenmlCbor.id() as u32)
        .unwrap();
    request.payload(&payload).unwrap();
    let request_len = request.finish();

    let mut out = [0u8; 512];
    let emit = ep
        .receive(
            20,
            sid(1),
            &request_buf[..request_len],
            &mut out,
            &mut FixedRng,
        )
        .unwrap()
        .unwrap();
    let response = Message::decode(emit.bytes).unwrap();
    assert_eq!(response.response_code(), codes::CONTENT);
    assert_eq!(
        response.option_uint(option::CONTENT_FORMAT),
        Some(ContentFormat::SenmlCbor.id() as u32)
    );
    let mut decoder = SenmlDecoder::new(response.payload).unwrap();
    let first = decoder.next_record().unwrap().unwrap();
    let second = decoder.next_record().unwrap().unwrap();
    assert_eq!(first.path, Path::parse("/3/0/0").unwrap());
    assert_eq!(
        first.value_as(DataType::String).unwrap(),
        ResourceValue::Str("slim2m")
    );
    assert_eq!(second.path, Path::parse("/3/0/6/1").unwrap());
    assert_eq!(
        second.value_as(DataType::Integer).unwrap(),
        ResourceValue::Int(11)
    );
    assert_eq!(decoder.next_record().unwrap(), None);
    decoder.finish().unwrap();
}

#[cfg(feature = "cbor")]
#[test]
fn observe_composite_notifies_all_paths_once_and_cancels_independently() {
    registered!(ep);
    // [{n:"/3/0/0"}, {n:"/3/0/6/1"}]
    let selectors = [
        0x82, 0xa1, 0x00, 0x66, b'/', b'3', b'/', b'0', b'/', b'0', 0xa1, 0x00, 0x68, b'/', b'3',
        b'/', b'0', b'/', b'6', b'/', b'1',
    ];
    let mut request_bytes = [0u8; 128];
    let mut request =
        Encoder::new(&mut request_bytes, Type::Con, method::FETCH, 0x460, b"cmp").unwrap();
    request.option_uint(option::OBSERVE, 0).unwrap();
    request
        .option_uint(
            option::CONTENT_FORMAT,
            ContentFormat::SenmlEtchCbor.id() as u32,
        )
        .unwrap();
    request
        .option_uint(option::ACCEPT, ContentFormat::SenmlCbor.id() as u32)
        .unwrap();
    request.payload(&selectors).unwrap();
    let request_len = request.finish();
    let mut response_out = [0u8; 512];
    let initial = ep
        .receive(
            30,
            sid(1),
            &request_bytes[..request_len],
            &mut response_out,
            &mut FixedRng,
        )
        .unwrap()
        .unwrap();
    let initial = Message::decode(initial.bytes).unwrap();
    assert_eq!(initial.response_code(), codes::CONTENT);
    assert_eq!(initial.option_uint(option::OBSERVE), Some(0));
    let mut decoder = SenmlDecoder::new(initial.payload).unwrap();
    assert_eq!(
        decoder.next_record().unwrap().unwrap().path,
        Path::parse("/3/0/0").unwrap()
    );
    assert_eq!(
        decoder.next_record().unwrap().unwrap().path,
        Path::parse("/3/0/6/1").unwrap()
    );
    decoder.finish().unwrap();

    // A separate single observation on one selected path must coexist.
    let mut single_bytes = [0u8; 96];
    let mut single =
        Encoder::new(&mut single_bytes, Type::Con, method::GET, 0x461, b"one").unwrap();
    single.option_uint(option::OBSERVE, 0).unwrap();
    single.uri_path(Path::parse("/3/0/0").unwrap()).unwrap();
    let single_len = single.finish();
    ep.receive(
        31,
        sid(1),
        &single_bytes[..single_len],
        &mut [0u8; 256],
        &mut FixedRng,
    )
    .unwrap();
    assert_eq!(ep.client().observation_count(), 3);

    let mut cursor = 0;
    let mut notify_out = [0u8; 512];
    let composite = ep
        .notify_changed(
            32,
            Path::parse("/3/0/0").unwrap(),
            &mut cursor,
            &mut notify_out,
            &mut FixedRng,
        )
        .unwrap()
        .unwrap();
    let composite = Message::decode(composite.bytes).unwrap();
    assert_eq!(composite.token, b"cmp");
    let mut decoder = SenmlDecoder::new(composite.payload).unwrap();
    assert_eq!(
        decoder.next_record().unwrap().unwrap().path,
        Path::parse("/3/0/0").unwrap()
    );
    assert_eq!(
        decoder.next_record().unwrap().unwrap().path,
        Path::parse("/3/0/6/1").unwrap()
    );
    assert_eq!(decoder.next_record().unwrap(), None);
    decoder.finish().unwrap();

    let mut single_notify_out = [0u8; 256];
    let single_notify = ep
        .notify_changed(
            32,
            Path::parse("/3/0/0").unwrap(),
            &mut cursor,
            &mut single_notify_out,
            &mut FixedRng,
        )
        .unwrap()
        .unwrap();
    assert_eq!(Message::decode(single_notify.bytes).unwrap().token, b"one");
    assert!(ep
        .notify_changed(
            32,
            Path::parse("/3/0/0").unwrap(),
            &mut cursor,
            &mut [0u8; 256],
            &mut FixedRng,
        )
        .unwrap()
        .is_none());

    let mut cancel_bytes = [0u8; 128];
    let mut cancel =
        Encoder::new(&mut cancel_bytes, Type::Con, method::FETCH, 0x462, b"cmp").unwrap();
    cancel.option_uint(option::OBSERVE, 1).unwrap();
    cancel
        .option_uint(
            option::CONTENT_FORMAT,
            ContentFormat::SenmlEtchCbor.id() as u32,
        )
        .unwrap();
    cancel.payload(&selectors).unwrap();
    let cancel_len = cancel.finish();
    let mut cancel_out = [0u8; 128];
    let cancelled = ep
        .receive(
            33,
            sid(1),
            &cancel_bytes[..cancel_len],
            &mut cancel_out,
            &mut FixedRng,
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        Message::decode(cancelled.bytes).unwrap().response_code(),
        codes::CONTENT
    );
    assert_eq!(
        ep.client().observation_count(),
        1,
        "Cancel Observation-Composite must retain the single observation"
    );
}

#[cfg(feature = "cbor")]
#[test]
fn hqmax_keeps_newest_samples_and_reconnect_flushes_original_values_and_times_in_order() {
    let enabled = Cell::new(true);
    let value = Cell::new(0.0);
    let mut store = TestNotificationStore::new();
    let mut server = StoringServer { enabled: &enabled };
    let mut sensor = Sensor { value: &value };
    let mut objects: [&mut dyn Object; 2] = [&mut server, &mut sensor];
    let client: Client<'_, '_, 1, 2> = Client::new(&mut objects, Policy::default());
    let mut ep: Endpoint<'_, '_, 1, 2> = Endpoint::new(client, "urn:example:historical");
    ep.set_notification_store(&mut store);
    ep.add_server(sid(1)).unwrap();

    let mut register_out = [0u8; 512];
    let register = ep
        .handle(0, sid(1), Input::Start, &mut register_out, &mut FixedRng)
        .unwrap()
        .unwrap();
    let mut register_bytes = [0u8; 512];
    register_bytes[..register.bytes.len()].copy_from_slice(register.bytes);
    let request = Message::decode(&register_bytes[..register.bytes.len()]).unwrap();
    let mut accepted = [0u8; 64];
    let accepted_len = register_response(&mut accepted, &request);
    ep.receive(
        1,
        sid(1),
        &accepted[..accepted_len],
        &mut [0u8; 256],
        &mut FixedRng,
    )
    .unwrap();

    let path = Path::parse("/3303/0/5700").unwrap();
    let mut observe_bytes = [0u8; 96];
    let mut observe = Encoder::new(
        &mut observe_bytes,
        Type::Con,
        method::GET,
        0x701,
        b"history",
    )
    .unwrap();
    observe.option_uint(option::OBSERVE, 0).unwrap();
    observe.uri_path(path).unwrap();
    observe
        .option_uint(option::ACCEPT, ContentFormat::SenmlCbor.id() as u32)
        .unwrap();
    let observe_len = observe.finish();
    ep.receive(
        2,
        sid(1),
        &observe_bytes[..observe_len],
        &mut [0u8; 256],
        &mut FixedRng,
    )
    .unwrap();
    ep.attributes
        .set(
            sid(1),
            path,
            Attributes {
                hqmax: Some(2),
                ..Attributes::default()
            },
        )
        .unwrap();

    let mut retry_out = [0u8; 512];
    let retry = ep
        .handle(
            3,
            sid(1),
            Input::TransportLost,
            &mut retry_out,
            &mut FixedRng,
        )
        .unwrap()
        .unwrap();
    let mut retry_bytes = [0u8; 512];
    retry_bytes[..retry.bytes.len()].copy_from_slice(retry.bytes);
    let retry_len = retry.bytes.len();

    for (now, sample, timestamp) in [(4, 10.0, 1_001.0), (5, 20.0, 1_002.0), (6, 30.0, 1_003.0)] {
        value.set(sample);
        let mut cursor = 0;
        assert!(ep
            .notify_changed_timestamped(
                now,
                timestamp,
                path,
                &mut cursor,
                &mut [0u8; 512],
                &mut FixedRng,
            )
            .unwrap()
            .is_none());
    }

    let retry = Message::decode(&retry_bytes[..retry_len]).unwrap();
    let accepted_len = register_response(&mut accepted, &retry);
    ep.receive(
        7,
        sid(1),
        &accepted[..accepted_len],
        &mut [0u8; 256],
        &mut FixedRng,
    )
    .unwrap();

    for (expected_value, expected_time) in [(20.0, 1_002.0), (30.0, 1_003.0)] {
        let mut notify_out = [0u8; 512];
        let emitted = ep
            .poll(8, &mut notify_out, &mut FixedRng)
            .unwrap()
            .expect("stored notification must flush oldest-first");
        let notification = Message::decode(emitted.bytes).unwrap();
        assert_eq!(notification.token, b"history");
        assert_eq!(
            notification.option_uint(option::CONTENT_FORMAT),
            Some(ContentFormat::SenmlCbor.id() as u32)
        );
        let mut decoder = SenmlDecoder::new(notification.payload).unwrap();
        let record = decoder.next_record().unwrap().unwrap();
        assert_eq!(record.path, path);
        assert_eq!(record.time, Some(expected_time));
        assert_eq!(
            record.value_as(DataType::Float).unwrap(),
            ResourceValue::Float(expected_value)
        );
        decoder.finish().unwrap();

        let mut ack_bytes = [0u8; 16];
        let ack = Encoder::new(&mut ack_bytes, Type::Ack, 0, notification.id, &[]).unwrap();
        let ack_len = ack.finish();
        ep.receive(
            9,
            sid(1),
            &ack_bytes[..ack_len],
            &mut [0u8; 64],
            &mut FixedRng,
        )
        .unwrap();
    }
    assert!(ep
        .poll(10, &mut [0u8; 512], &mut FixedRng)
        .unwrap()
        .is_none());

    // Server /1/x/6=false discards later offline Notify operations even though the
    // observation still has hqmax.
    enabled.set(false);
    ep.handle(
        11,
        sid(1),
        Input::TransportLost,
        &mut [0u8; 512],
        &mut FixedRng,
    )
    .unwrap();
    value.set(40.0);
    let mut cursor = 0;
    assert!(ep
        .notify_changed_timestamped(
            12,
            1_004.0,
            path,
            &mut cursor,
            &mut [0u8; 512],
            &mut FixedRng,
        )
        .unwrap()
        .is_none());
    let _ = ep;
    assert!(!store.has_notifications(sid(1)));
}

#[cfg(feature = "cbor")]
#[test]
fn write_composite_prepares_every_path_before_applying_atomically() {
    let first = Cell::new(1);
    let second = Cell::new(2);
    let mut server = Server1;
    let mut config = Config {
        first: &first,
        second: &second,
    };
    let mut objects: [&mut dyn Object; 2] = [&mut server, &mut config];
    let client: Client<'_, '_, 1, 4> = Client::new(&mut objects, Policy::default());
    let mut ep: Endpoint<'_, '_, 1, 4> = Endpoint::new(client, "urn:example:composite");
    ep.add_server(sid(1)).unwrap();
    let mut registration = [0u8; 512];
    let register = ep
        .handle(0, sid(1), Input::Start, &mut registration, &mut FixedRng)
        .unwrap()
        .unwrap();
    let mut register_bytes = [0u8; 512];
    register_bytes[..register.bytes.len()].copy_from_slice(register.bytes);
    let register = Message::decode(&register_bytes[..register.bytes.len()]).unwrap();
    let mut accepted = [0u8; 128];
    let accepted_len = register_response(&mut accepted, &register);
    ep.receive(
        1,
        sid(1),
        &accepted[..accepted_len],
        &mut [0u8; 512],
        &mut FixedRng,
    )
    .unwrap();

    let records = [
        SenmlRecord {
            path: Path::parse("/1024/0/1").unwrap(),
            time: None,
            value: ResourceValue::Int(10),
        },
        SenmlRecord {
            path: Path::parse("/1024/0/2").unwrap(),
            time: None,
            value: ResourceValue::Int(20),
        },
    ];
    let mut payload = [0u8; 128];
    let payload_len = crate::senml::encode(Path::ROOT, None, &records, &mut payload).unwrap();
    let mut request_buf = [0u8; 256];
    let mut request =
        Encoder::new(&mut request_buf, Type::Con, method::IPATCH, 0x46, b"wc").unwrap();
    request
        .option_uint(option::CONTENT_FORMAT, ContentFormat::SenmlCbor.id() as u32)
        .unwrap();
    request.payload(&payload[..payload_len]).unwrap();
    let request_len = request.finish();
    let mut out = [0u8; 512];
    let response = ep
        .receive(
            2,
            sid(1),
            &request_buf[..request_len],
            &mut out,
            &mut FixedRng,
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        Message::decode(response.bytes).unwrap().response_code(),
        codes::CHANGED
    );
    assert_eq!((first.get(), second.get()), (10, 20));

    let rejected = [
        SenmlRecord {
            path: Path::parse("/1024/0/1").unwrap(),
            time: None,
            value: ResourceValue::Int(30),
        },
        SenmlRecord {
            path: Path::parse("/1024/0/2").unwrap(),
            time: None,
            value: ResourceValue::Int(99),
        },
    ];
    let payload_len = crate::senml::encode(Path::ROOT, None, &rejected, &mut payload).unwrap();
    let mut request =
        Encoder::new(&mut request_buf, Type::Con, method::IPATCH, 0x47, b"wc").unwrap();
    request
        .option_uint(option::CONTENT_FORMAT, ContentFormat::SenmlCbor.id() as u32)
        .unwrap();
    request.payload(&payload[..payload_len]).unwrap();
    let request_len = request.finish();
    let response = ep
        .receive(
            3,
            sid(1),
            &request_buf[..request_len],
            &mut out,
            &mut FixedRng,
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        Message::decode(response.bytes).unwrap().response_code(),
        codes::BAD_REQUEST
    );
    assert_eq!(
        (first.get(), second.get()),
        (10, 20),
        "a failed prepare pass must leave every resource unchanged"
    );
}

#[test]
fn an_unknown_path_is_4_04_without_reaching_the_data_model() {
    registered!(ep);
    for path in ["/9/0/0", "/3/0/99"] {
        let mut request_buf = [0u8; 128];
        let mut enc = Encoder::new(&mut request_buf, Type::Con, method::GET, 0x41, b"t").unwrap();
        enc.uri_path(Path::parse(path).unwrap()).unwrap();
        let n = enc.finish();

        let mut out = [0u8; 512];
        let emit = ep
            .receive(20, sid(1), &request_buf[..n], &mut out, &mut FixedRng)
            .unwrap()
            .unwrap();
        assert_eq!(
            Message::decode(emit.bytes).unwrap().response_code(),
            codes::NOT_FOUND,
            "path {path}"
        );
    }
}

#[test]
#[cfg(feature = "cbor")]
fn reads_at_all_four_depths_return_the_selected_senml_records() {
    registered!(ep);
    let cases = [
        ("/3", &["/3/0/0", "/3/0/6/0", "/3/0/6/1"][..]),
        ("/3/0", &["/3/0/0", "/3/0/6/0", "/3/0/6/1"][..]),
        ("/3/0/6", &["/3/0/6/0", "/3/0/6/1"][..]),
        ("/3/0/6/1", &["/3/0/6/1"][..]),
    ];
    for (index, (requested, expected)) in cases.into_iter().enumerate() {
        let mut request_buf = [0u8; 128];
        let mut enc = Encoder::new(
            &mut request_buf,
            Type::Con,
            method::GET,
            0x42 + index as u16,
            b"t",
        )
        .unwrap();
        enc.uri_path(Path::parse(requested).unwrap()).unwrap();
        enc.option_uint(option::ACCEPT, ContentFormat::SenmlCbor.id() as u32)
            .unwrap();
        let n = enc.finish();

        let mut out = [0u8; 1024];
        let emit = ep
            .receive(
                20 + index as u64,
                sid(1),
                &request_buf[..n],
                &mut out,
                &mut FixedRng,
            )
            .unwrap()
            .unwrap();
        let response = Message::decode(emit.bytes).unwrap();
        assert_eq!(response.response_code(), codes::CONTENT, "{requested}");
        assert_eq!(
            response.option_uint(option::CONTENT_FORMAT),
            Some(ContentFormat::SenmlCbor.id() as u32)
        );
        let mut decoder = crate::senml::SenmlDecoder::new(response.payload).unwrap();
        for expected_path in expected {
            let record = decoder.next_record().unwrap().unwrap();
            assert_eq!(
                record.path,
                Path::parse(expected_path).unwrap(),
                "{requested}"
            );
        }
        assert_eq!(decoder.next_record().unwrap(), None, "{requested}");
        decoder.finish().unwrap();
    }
}

#[test]
fn tlv_read_encodes_object_instance_resource_and_resource_instance_depths() {
    registered!(ep);
    let cases = [
        ("/3", &["/3/0/0", "/3/0/6/0", "/3/0/6/1"][..]),
        ("/3/0", &["/3/0/0", "/3/0/6/0", "/3/0/6/1"][..]),
        ("/3/0/6", &["/3/0/6/0", "/3/0/6/1"][..]),
        ("/3/0/6/1", &["/3/0/6/1"][..]),
    ];
    for (index, (requested, expected)) in cases.into_iter().enumerate() {
        let target = Path::parse(requested).unwrap();
        let mut request_buf = [0u8; 128];
        let mut request = Encoder::new(
            &mut request_buf,
            Type::Con,
            method::GET,
            0x4a + index as u16,
            b"tlv",
        )
        .unwrap();
        request.uri_path(target).unwrap();
        request
            .option_uint(option::ACCEPT, ContentFormat::Tlv.id() as u32)
            .unwrap();
        let request_len = request.finish();

        let mut out = [0u8; 1024];
        let response = ep
            .receive(
                30 + index as u64,
                sid(1),
                &request_buf[..request_len],
                &mut out,
                &mut FixedRng,
            )
            .unwrap()
            .unwrap();
        let response = Message::decode(response.bytes).unwrap();
        assert_eq!(response.response_code(), codes::CONTENT, "{requested}");
        assert_eq!(
            response.option_uint(option::CONTENT_FORMAT),
            Some(ContentFormat::Tlv.id() as u32)
        );
        let mut decoder = TlvDecoder::new(target, response.payload).unwrap();
        for expected_path in expected {
            assert_eq!(
                decoder.next_record().unwrap().unwrap().path,
                Path::parse(expected_path).unwrap(),
                "{requested}"
            );
        }
        assert_eq!(decoder.next_record().unwrap(), None, "{requested}");
        decoder.finish().unwrap();
    }
}

#[test]
fn int_651_tlv_sample_writes_the_device_instance_on_the_wire() {
    let mut device = WritableDevice {
        time: 0,
        offset: *b"+00:00",
        timezone: *b"Etc/UTC_____",
    };
    let mut objects: [&mut dyn Object; 1] = [&mut device];
    let client: Client<'_, '_, 1, 4> = Client::new(&mut objects, Policy::default());
    let mut endpoint: Endpoint<'_, '_, 1, 4> = Endpoint::new(client, "urn:example:tlv-int-651");
    endpoint.add_server(sid(1)).unwrap();
    let sample = [
        0xc4, 0x0d, 0x51, 0x82, 0x42, 0x8f, 0xc6, 0x0e, b'+', b'0', b'2', b':', b'0', b'0', 0xc8,
        0x0f, 0x0c, b'E', b'u', b'r', b'o', b'p', b'e', b'/', b'P', b'a', b'r', b'i', b's',
    ];
    let mut request_buf = [0u8; 128];
    let mut request =
        Encoder::new(&mut request_buf, Type::Con, method::POST, 0x4f, b"651").unwrap();
    request.uri_path(Path::parse("/3/0").unwrap()).unwrap();
    request
        .option_uint(option::CONTENT_FORMAT, ContentFormat::Tlv.id() as u32)
        .unwrap();
    request.payload(&sample).unwrap();
    let request_len = request.finish();
    let mut out = [0u8; 256];
    let response = endpoint
        .receive(
            30,
            sid(1),
            &request_buf[..request_len],
            &mut out,
            &mut FixedRng,
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        Message::decode(response.bytes).unwrap().response_code(),
        codes::CHANGED
    );
    let object = endpoint.client().object(3).unwrap();
    assert_eq!(
        object.read(Path::parse("/3/0/13").unwrap()).unwrap(),
        ResourceValue::Time(1_367_491_215)
    );
    assert_eq!(
        object.read(Path::parse("/3/0/14").unwrap()).unwrap(),
        ResourceValue::Str("+02:00")
    );
    assert_eq!(
        object.read(Path::parse("/3/0/15").unwrap()).unwrap(),
        ResourceValue::Str("Europe/Paris")
    );
}

#[cfg(feature = "json")]
#[test]
fn senml_json_read_and_write_are_connected_to_content_format_110() {
    let mut device = WritableDevice {
        time: 0,
        offset: *b"+00:00",
        timezone: *b"Etc/UTC_____",
    };
    let mut objects: [&mut dyn Object; 1] = [&mut device];
    let client: Client<'_, '_, 1, 4> = Client::new(&mut objects, Policy::default());
    let mut endpoint: Endpoint<'_, '_, 1, 4> = Endpoint::new(client, "urn:example:senml-json-wire");
    endpoint.add_server(sid(1)).unwrap();

    let payload = br#"[{"bn":"/3/0/","n":"13","v":1367491215},
                           {"n":"14","vs":"+02:00"},
                           {"n":"15","vs":"Europe/Paris"}]"#;
    let mut request_buf = [0u8; 256];
    let mut request =
        Encoder::new(&mut request_buf, Type::Con, method::POST, 0x5a, b"json").unwrap();
    request.uri_path(Path::parse("/3/0").unwrap()).unwrap();
    request
        .option_uint(option::CONTENT_FORMAT, ContentFormat::SenmlJson.id() as u32)
        .unwrap();
    request.payload(payload).unwrap();
    let request_len = request.finish();
    let mut out = [0u8; 512];
    let response = endpoint
        .receive(
            30,
            sid(1),
            &request_buf[..request_len],
            &mut out,
            &mut FixedRng,
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        Message::decode(response.bytes).unwrap().response_code(),
        codes::CHANGED
    );

    let mut read_buf = [0u8; 128];
    let mut read = Encoder::new(&mut read_buf, Type::Con, method::GET, 0x5b, b"json").unwrap();
    read.uri_path(Path::parse("/3/0").unwrap()).unwrap();
    read.option_uint(option::ACCEPT, ContentFormat::SenmlJson.id() as u32)
        .unwrap();
    let read_len = read.finish();
    let mut read_out = [0u8; 1024];
    let response = endpoint
        .receive(
            31,
            sid(1),
            &read_buf[..read_len],
            &mut read_out,
            &mut FixedRng,
        )
        .unwrap()
        .unwrap();
    let response = Message::decode(response.bytes).unwrap();
    assert_eq!(response.response_code(), codes::CONTENT);
    assert_eq!(
        response.option_uint(option::CONTENT_FORMAT),
        Some(ContentFormat::SenmlJson.id() as u32)
    );
    let mut decoder = JsonDecoder::new(response.payload).unwrap();
    for expected in ["/3/0/13", "/3/0/14", "/3/0/15"] {
        let mut scratch = [0u8; 64];
        assert_eq!(
            decoder.next_record(&mut scratch).unwrap().unwrap().path,
            Path::parse(expected).unwrap()
        );
    }
    assert_eq!(decoder.next_record(&mut []).unwrap(), None);
    decoder.finish().unwrap();
}

#[test]
fn reading_an_execute_only_resource_is_method_not_allowed() {
    registered!(ep);
    let mut request_buf = [0u8; 128];
    let mut enc = Encoder::new(&mut request_buf, Type::Con, method::GET, 0x51, b"t").unwrap();
    enc.uri_path(Path::parse("/3/0/4").unwrap()).unwrap();
    let n = enc.finish();
    let mut out = [0u8; 512];
    let response = ep
        .receive(20, sid(1), &request_buf[..n], &mut out, &mut FixedRng)
        .unwrap()
        .unwrap();
    assert_eq!(
        Message::decode(response.bytes).unwrap().response_code(),
        codes::METHOD_NOT_ALLOWED
    );
}

#[test]
fn execute_validates_arguments_then_dispatches_with_changed() {
    registered!(ep);
    for (id, payload, expected) in [
        (0x52, b"0='reboot'".as_slice(), codes::CHANGED),
        (0x53, b"0='unterminated".as_slice(), codes::BAD_REQUEST),
    ] {
        let mut request_buf = [0u8; 128];
        let mut request =
            Encoder::new(&mut request_buf, Type::Con, method::POST, id, b"e").unwrap();
        request.uri_path(Path::parse("/3/0/4").unwrap()).unwrap();
        request.payload(payload).unwrap();
        let len = request.finish();
        let mut out = [0u8; 256];
        let response = ep
            .receive(20, sid(1), &request_buf[..len], &mut out, &mut FixedRng)
            .unwrap()
            .unwrap();
        assert_eq!(
            Message::decode(response.bytes).unwrap().response_code(),
            expected
        );
    }
}

#[test]
fn write_attributes_parses_every_field_rejects_inconsistency_and_is_per_server() {
    let mut device = Device;
    let mut server = Server1;
    let mut objects: [&mut dyn Object; 2] = [&mut server, &mut device];
    let client: Client<'_, '_, 2, 4> = Client::new(&mut objects, Policy::default());
    let mut ep: Endpoint<'_, '_, 2, 4> = Endpoint::new(client, "urn:example:attrs");
    ep.add_server(sid(1)).unwrap();
    ep.add_server(sid(2)).unwrap();

    let mut request_buf = [0u8; 256];
    let mut request = Encoder::new(&mut request_buf, Type::Con, method::PUT, 0x55, b"a").unwrap();
    request.uri_path(Path::parse("/3/0/0").unwrap()).unwrap();
    for field in [
        "pmin=10", "pmax=60", "epmin=1", "epmax=2", "lt=0", "gt=10", "st=1", "con=1", "hqmax=5",
        "edge=1",
    ] {
        request.option_str(option::URI_QUERY, field).unwrap();
    }
    let n = request.finish();
    let mut out = [0u8; 512];
    let response = ep
        .receive(10, sid(1), &request_buf[..n], &mut out, &mut FixedRng)
        .unwrap()
        .unwrap();
    assert_eq!(
        Message::decode(response.bytes).unwrap().response_code(),
        codes::CHANGED
    );
    let attributes = ep.attributes(sid(1), Path::parse("/3/0/0").unwrap());
    assert_eq!(attributes.pmin, Some(10));
    assert_eq!(attributes.pmax, Some(60));
    assert_eq!(attributes.epmin, Some(1));
    assert_eq!(attributes.epmax, Some(2));
    assert_eq!(attributes.con, Some(1));
    assert_eq!(attributes.hqmax, Some(5));
    assert_eq!(attributes.edge, Some(1));
    assert!(
        ep.attributes(sid(2), Path::parse("/3/0/0").unwrap())
            .is_empty(),
        "server 2 must not see server 1's attributes"
    );

    let mut bad_buf = [0u8; 128];
    let mut bad = Encoder::new(&mut bad_buf, Type::Con, method::PUT, 0x56, b"b").unwrap();
    bad.uri_path(Path::parse("/3/0/0").unwrap()).unwrap();
    bad.option_str(option::URI_QUERY, "gt=1").unwrap();
    let n = bad.finish();
    let mut out = [0u8; 512];
    let response = ep
        .receive(11, sid(1), &bad_buf[..n], &mut out, &mut FixedRng)
        .unwrap()
        .unwrap();
    assert_eq!(
        Message::decode(response.bytes).unwrap().response_code(),
        codes::BAD_REQUEST
    );
    assert_eq!(
        ep.attributes(sid(1), Path::parse("/3/0/0").unwrap())
            .gt
            .unwrap()
            .value(),
        10.0,
        "the invalid candidate must not replace the stored set"
    );
}

#[test]
fn pmin_defers_a_change_and_poll_sends_it_at_the_floor() {
    sensor_endpoint!(ep, value);
    set_sensor_attributes(&mut ep, 0x90, "pmin=10");
    observe_sensor(&mut ep, 0x91);
    value.set(1.0);

    let mut cursor = 0;
    assert!(ep
        .notify_changed(
            1_000,
            Path::parse("/3303/0/5700").unwrap(),
            &mut cursor,
            &mut [0u8; 512],
            &mut FixedRng,
        )
        .unwrap()
        .is_none());
    assert_eq!(ep.wake_at(), Some(10_000));
    assert!(ep
        .poll(9_999, &mut [0u8; 512], &mut FixedRng)
        .unwrap()
        .is_none());
    assert!(ep
        .poll(10_000, &mut [0u8; 512], &mut FixedRng)
        .unwrap()
        .is_some());
}

#[test]
fn pmax_notifies_when_nothing_changed() {
    sensor_endpoint!(ep, _value);
    set_sensor_attributes(&mut ep, 0x92, "pmax=5");
    observe_sensor(&mut ep, 0x93);

    assert!(ep
        .poll(4_999, &mut [0u8; 512], &mut FixedRng)
        .unwrap()
        .is_none());
    let mut out = [0u8; 512];
    let notification = ep
        .poll(5_000, &mut out, &mut FixedRng)
        .unwrap()
        .expect("pmax is a notification ceiling");
    assert_eq!(
        Message::decode(notification.bytes)
            .unwrap()
            .option_uint(option::OBSERVE),
        Some(1)
    );
}

#[test]
fn gt_fires_on_crossing_not_on_every_sample_above() {
    sensor_endpoint!(ep, value);
    value.set(5.0);
    set_sensor_attributes(&mut ep, 0x94, "gt=10");
    observe_sensor(&mut ep, 0x95);
    let path = Path::parse("/3303/0/5700").unwrap();

    value.set(11.0);
    let mut out = [0u8; 512];
    let mut cursor = 0;
    let emit = ep
        .notify_changed(1, path, &mut cursor, &mut out, &mut FixedRng)
        .unwrap()
        .unwrap();
    let message = Message::decode(emit.bytes).unwrap();
    acknowledge(&mut ep, &message, 2);

    value.set(12.0);
    let mut cursor = 0;
    assert!(ep
        .notify_changed(3, path, &mut cursor, &mut [0u8; 512], &mut FixedRng,)
        .unwrap()
        .is_none());
    value.set(9.0);
    let mut cursor = 0;
    assert!(ep
        .notify_changed(4, path, &mut cursor, &mut [0u8; 512], &mut FixedRng,)
        .unwrap()
        .is_some());
}

#[test]
fn lt_fires_on_crossing_not_on_every_sample_below() {
    sensor_endpoint!(ep, value);
    value.set(15.0);
    set_sensor_attributes(&mut ep, 0x96, "lt=10");
    observe_sensor(&mut ep, 0x97);
    let path = Path::parse("/3303/0/5700").unwrap();

    value.set(9.0);
    let mut out = [0u8; 512];
    let mut cursor = 0;
    let emit = ep
        .notify_changed(1, path, &mut cursor, &mut out, &mut FixedRng)
        .unwrap()
        .unwrap();
    let message = Message::decode(emit.bytes).unwrap();
    acknowledge(&mut ep, &message, 2);
    value.set(8.0);
    let mut cursor = 0;
    assert!(ep
        .notify_changed(3, path, &mut cursor, &mut [0u8; 512], &mut FixedRng,)
        .unwrap()
        .is_none());
    value.set(11.0);
    let mut cursor = 0;
    assert!(ep
        .notify_changed(4, path, &mut cursor, &mut [0u8; 512], &mut FixedRng,)
        .unwrap()
        .is_some());
}

#[test]
fn st_suppresses_changes_smaller_than_the_step() {
    sensor_endpoint!(ep, value);
    set_sensor_attributes(&mut ep, 0x98, "st=5");
    observe_sensor(&mut ep, 0x99);
    let path = Path::parse("/3303/0/5700").unwrap();

    value.set(3.0);
    let mut cursor = 0;
    assert!(ep
        .notify_changed(1, path, &mut cursor, &mut [0u8; 512], &mut FixedRng,)
        .unwrap()
        .is_none());
    value.set(6.0);
    let mut cursor = 0;
    assert!(ep
        .notify_changed(2, path, &mut cursor, &mut [0u8; 512], &mut FixedRng,)
        .unwrap()
        .is_some());
}

#[test]
fn edge_one_notifies_only_on_false_to_true_transition() {
    let value = Cell::new(false);
    let mut sensor = BoolSensor { value: &value };
    let mut objects: [&mut dyn Object; 1] = [&mut sensor];
    let client: Client<'_, '_, 1, 4> = Client::new(&mut objects, Policy::default());
    let mut ep: Endpoint<'_, '_, 1, 4> = Endpoint::new(client, "urn:example:bool");
    ep.add_server(sid(1)).unwrap();
    let path = Path::parse("/3304/0/5850").unwrap();
    ep.attributes
        .set(
            sid(1),
            path,
            Attributes {
                edge: Some(1),
                ..Attributes::default()
            },
        )
        .unwrap();

    let mut observe = [0u8; 96];
    let mut encoder = Encoder::new(&mut observe, Type::Con, method::GET, 0x9a, b"edge").unwrap();
    encoder.option_uint(option::OBSERVE, 0).unwrap();
    encoder.uri_path(path).unwrap();
    let observe_len = encoder.finish();
    ep.receive(
        0,
        sid(1),
        &observe[..observe_len],
        &mut [0u8; 256],
        &mut FixedRng,
    )
    .unwrap();

    let mut cursor = 0;
    assert!(ep
        .notify_changed(1, path, &mut cursor, &mut [0u8; 256], &mut FixedRng)
        .unwrap()
        .is_none());
    value.set(true);
    let mut cursor = 0;
    let mut out = [0u8; 256];
    let notification = ep
        .notify_changed(2, path, &mut cursor, &mut out, &mut FixedRng)
        .unwrap()
        .expect("edge=1 fires on false-to-true");
    let message = Message::decode(notification.bytes).unwrap();
    acknowledge(&mut ep, &message, 3);

    value.set(false);
    let mut cursor = 0;
    assert!(ep
        .notify_changed(4, path, &mut cursor, &mut [0u8; 256], &mut FixedRng)
        .unwrap()
        .is_none());
}

#[test]
fn con_attribute_changes_notification_reliability_on_the_wire() {
    sensor_endpoint!(ep, value);
    let path = Path::parse("/3303/0/5700").unwrap();
    set_sensor_attributes(&mut ep, 0xa0, "con=0");
    observe_sensor(&mut ep, 0xa1);

    value.set(1.0);
    let mut cursor = 0;
    let mut out = [0u8; 512];
    let notification = ep
        .notify_changed(1, path, &mut cursor, &mut out, &mut FixedRng)
        .unwrap()
        .unwrap();
    assert_eq!(Message::decode(notification.bytes).unwrap().ty, Type::Non);
    assert!(
        ep.poll(2_001, &mut out, &mut FixedRng).unwrap().is_none(),
        "con=0 notification is not retransmitted"
    );

    set_sensor_attributes(&mut ep, 0xa2, "con=1");
    value.set(2.0);
    let mut cursor = 0;
    let notification = ep
        .notify_changed(2_002, path, &mut cursor, &mut out, &mut FixedRng)
        .unwrap()
        .unwrap();
    assert_eq!(Message::decode(notification.bytes).unwrap().ty, Type::Con);
    assert!(
        ep.poll(4_002, &mut out, &mut FixedRng).unwrap().is_some(),
        "con=1 notification participates in CoAP retransmission"
    );
}

#[test]
#[cfg(feature = "cbor")]
fn put_replaces_post_partially_updates_and_write_errors_are_precise() {
    let first = Cell::new(1i64);
    let second = Cell::new(5i64);
    let mut config = Config {
        first: &first,
        second: &second,
    };
    let mut objects: [&mut dyn Object; 1] = [&mut config];
    let client: Client<'_, '_, 1, 4> = Client::new(&mut objects, Policy::default());
    let mut ep: Endpoint<'_, '_, 1, 4> = Endpoint::new(client, "urn:example:config");
    ep.add_server(sid(1)).unwrap();

    let record = [SenmlRecord {
        path: Path::parse("/1024/0/1").unwrap(),
        time: None,
        value: ResourceValue::Int(7),
    }];
    let mut payload = [0u8; 128];
    let payload_len =
        crate::senml::encode(Path::parse("/1024/0").unwrap(), None, &record, &mut payload).unwrap();
    let mut request_buf = [0u8; 256];
    let mut put = Encoder::new(&mut request_buf, Type::Con, method::PUT, 0xa0, b"w").unwrap();
    put.uri_path(Path::parse("/1024/0").unwrap()).unwrap();
    put.option_uint(option::CONTENT_FORMAT, ContentFormat::SenmlCbor.id() as u32)
        .unwrap();
    put.payload(&payload[..payload_len]).unwrap();
    let len = put.finish();
    let mut out = [0u8; 512];
    let response = ep
        .receive(1, sid(1), &request_buf[..len], &mut out, &mut FixedRng)
        .unwrap()
        .unwrap();
    assert_eq!(
        Message::decode(response.bytes).unwrap().response_code(),
        codes::CHANGED
    );
    assert_eq!(first.get(), 7);
    assert_eq!(
        second.get(),
        0,
        "PUT clears a writable value absent from the pack"
    );

    second.set(5);
    let record = [SenmlRecord {
        path: Path::parse("/1024/0/1").unwrap(),
        time: None,
        value: ResourceValue::Int(9),
    }];
    let payload_len =
        crate::senml::encode(Path::parse("/1024/0").unwrap(), None, &record, &mut payload).unwrap();
    let mut post_buf = [0u8; 256];
    let mut post = Encoder::new(&mut post_buf, Type::Con, method::POST, 0xa1, b"w").unwrap();
    post.uri_path(Path::parse("/1024/0").unwrap()).unwrap();
    post.option_uint(option::CONTENT_FORMAT, ContentFormat::SenmlCbor.id() as u32)
        .unwrap();
    post.payload(&payload[..payload_len]).unwrap();
    let len = post.finish();
    let mut out = [0u8; 512];
    ep.receive(2, sid(1), &post_buf[..len], &mut out, &mut FixedRng)
        .unwrap();
    assert_eq!(first.get(), 9);
    assert_eq!(
        second.get(),
        5,
        "POST leaves a writable value absent from the pack untouched"
    );

    for (id, path, payload, expected) in [
        (0xa2, "/1024/0/3", "4", codes::METHOD_NOT_ALLOWED),
        (0xa3, "/1024/0/1", "not-an-int", codes::BAD_REQUEST),
    ] {
        let mut request_buf = [0u8; 128];
        let mut request = Encoder::new(&mut request_buf, Type::Con, method::PUT, id, b"w").unwrap();
        request.uri_path(Path::parse(path).unwrap()).unwrap();
        request.option_uint(option::CONTENT_FORMAT, 0).unwrap();
        request.payload(payload.as_bytes()).unwrap();
        let len = request.finish();
        let mut out = [0u8; 256];
        let response = ep
            .receive(3, sid(1), &request_buf[..len], &mut out, &mut FixedRng)
            .unwrap()
            .unwrap();
        assert_eq!(
            Message::decode(response.bytes).unwrap().response_code(),
            expected,
            "{path}"
        );
    }
}

#[cfg(feature = "cbor")]
#[test]
fn cbor_single_resource_write_then_read_round_trips_on_wire() {
    let first = Cell::new(0);
    let second = Cell::new(0);
    let mut config = Config {
        first: &first,
        second: &second,
    };
    let mut objects: [&mut dyn Object; 1] = [&mut config];
    let client: Client<'_, '_, 1, 4> = Client::new(&mut objects, Policy::default());
    let mut ep: Endpoint<'_, '_, 1, 4> = Endpoint::new(client, "urn:example:cbor-value");
    ep.add_server(sid(1)).unwrap();
    let path = Path::parse("/1024/0/1").unwrap();

    let mut value = [0u8; 16];
    let value_len = crate::cbor_value::encode(ResourceValue::Int(-17), &mut value).unwrap();
    let mut put_bytes = [0u8; 96];
    let mut put = Encoder::new(&mut put_bytes, Type::Con, method::PUT, 120, b"cw").unwrap();
    put.uri_path(path).unwrap();
    put.option_uint(option::CONTENT_FORMAT, ContentFormat::Cbor.id() as u32)
        .unwrap();
    put.payload(&value[..value_len]).unwrap();
    let put_len = put.finish();
    let mut put_out = [0u8; 128];
    let response = ep
        .receive(
            0,
            sid(1),
            &put_bytes[..put_len],
            &mut put_out,
            &mut FixedRng,
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        Message::decode(response.bytes).unwrap().response_code(),
        codes::CHANGED
    );
    assert_eq!(first.get(), -17);

    let mut get_bytes = [0u8; 64];
    let mut get = Encoder::new(&mut get_bytes, Type::Con, method::GET, 121, b"cr").unwrap();
    get.uri_path(path).unwrap();
    get.option_uint(option::ACCEPT, ContentFormat::Cbor.id() as u32)
        .unwrap();
    let get_len = get.finish();
    let mut get_out = [0u8; 128];
    let response = ep
        .receive(
            1,
            sid(1),
            &get_bytes[..get_len],
            &mut get_out,
            &mut FixedRng,
        )
        .unwrap()
        .unwrap();
    let response = Message::decode(response.bytes).unwrap();
    assert_eq!(response.response_code(), codes::CONTENT);
    assert_eq!(
        response.option_uint(option::CONTENT_FORMAT),
        Some(ContentFormat::Cbor.id() as u32)
    );
    assert_eq!(
        crate::cbor_value::decode(response.payload, DataType::Integer).unwrap(),
        ResourceValue::Int(-17)
    );
}

#[cfg(feature = "cbor")]
#[test]
fn lwm2m_cbor_instance_write_and_read_round_trip_on_wire() {
    let first = Cell::new(1);
    let second = Cell::new(2);
    let mut config = Config {
        first: &first,
        second: &second,
    };
    let mut objects: [&mut dyn Object; 1] = [&mut config];
    let client: Client<'_, '_, 1, 4> = Client::new(&mut objects, Policy::default());
    let mut ep: Endpoint<'_, '_, 1, 4> = Endpoint::new(client, "urn:example:lwm2m-cbor");
    ep.add_server(sid(1)).unwrap();
    let target = Path::parse("/1024/0").unwrap();
    let records = [
        crate::lwm2m_cbor::Record {
            path: Path::parse("/1024/0/1").unwrap(),
            value: ResourceValue::Int(11),
        },
        crate::lwm2m_cbor::Record {
            path: Path::parse("/1024/0/2").unwrap(),
            value: ResourceValue::Int(12),
        },
    ];
    let mut payload = [0u8; 96];
    let payload_len = crate::lwm2m_cbor::encode(&records, &mut payload).unwrap();

    let mut put_bytes = [0u8; 160];
    let mut put = Encoder::new(&mut put_bytes, Type::Con, method::PUT, 130, b"lw").unwrap();
    put.uri_path(target).unwrap();
    put.option_uint(option::CONTENT_FORMAT, ContentFormat::Lwm2mCbor.id() as u32)
        .unwrap();
    put.payload(&payload[..payload_len]).unwrap();
    let put_len = put.finish();
    let mut put_out = [0u8; 128];
    let response = ep
        .receive(
            0,
            sid(1),
            &put_bytes[..put_len],
            &mut put_out,
            &mut FixedRng,
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        Message::decode(response.bytes).unwrap().response_code(),
        codes::CHANGED
    );
    assert_eq!((first.get(), second.get()), (11, 12));

    let mut get_bytes = [0u8; 64];
    let mut get = Encoder::new(&mut get_bytes, Type::Con, method::GET, 131, b"lr").unwrap();
    get.uri_path(target).unwrap();
    get.option_uint(option::ACCEPT, ContentFormat::Lwm2mCbor.id() as u32)
        .unwrap();
    let get_len = get.finish();
    let mut out = [0u8; 256];
    let response = ep
        .receive(1, sid(1), &get_bytes[..get_len], &mut out, &mut FixedRng)
        .unwrap()
        .unwrap();
    let response = Message::decode(response.bytes).unwrap();
    assert_eq!(response.response_code(), codes::CONTENT);
    let mut decoder = crate::lwm2m_cbor::MapDecoder::new(response.payload).unwrap();
    let mut seen = 0;
    while let Some(record) = decoder.next_record().unwrap() {
        if record.path == Path::parse("/1024/0/1").unwrap() {
            assert_eq!(
                record.value_as(DataType::Integer).unwrap(),
                ResourceValue::Int(11)
            );
            seen |= 1;
        }
        if record.path == Path::parse("/1024/0/2").unwrap() {
            assert_eq!(
                record.value_as(DataType::Integer).unwrap(),
                ResourceValue::Int(12)
            );
            seen |= 2;
        }
    }
    decoder.finish().unwrap();
    assert_eq!(seen, 3);
}

#[test]
#[cfg(feature = "cbor")]
fn create_assignment_location_and_delete_response_codes_are_on_the_wire() {
    let mut multiple = Dynamic::new(1025, false, &[0]);
    let mut single = Dynamic::new(1026, true, &[]);
    let mut objects: [&mut dyn Object; 2] = [&mut multiple, &mut single];
    let client: Client<'_, '_, 1, 4> = Client::new(&mut objects, Policy::default());
    let mut ep: Endpoint<'_, '_, 1, 4> = Endpoint::new(client, "urn:example:dynamic");
    ep.add_server(sid(1)).unwrap();

    // No instance in an empty payload asks the client to assign one: lowest free is 1.
    let mut request_buf = [0u8; 128];
    let mut request = Encoder::new(&mut request_buf, Type::Con, method::POST, 0xb0, b"c").unwrap();
    request.uri_path(Path::parse("/1025").unwrap()).unwrap();
    let len = request.finish();
    let mut out = [0u8; 256];
    let response = ep
        .receive(1, sid(1), &request_buf[..len], &mut out, &mut FixedRng)
        .unwrap()
        .unwrap();
    let response = Message::decode(response.bytes).unwrap();
    assert_eq!(response.response_code(), codes::CREATED);
    let mut location = response
        .options()
        .flatten()
        .filter(|(number, _)| *number == option::LOCATION_PATH)
        .map(|(_, value)| value);
    assert_eq!(location.next(), Some(b"1025".as_slice()));
    assert_eq!(location.next(), Some(b"1".as_slice()));

    // A record naming instance 7 is the server-assigned mode.
    let records = [SenmlRecord {
        path: Path::parse("/1025/7/1").unwrap(),
        time: None,
        value: ResourceValue::Int(42),
    }];
    let mut payload = [0u8; 128];
    let payload_len = crate::senml::encode(
        Path::parse("/1025/7").unwrap(),
        None,
        &records,
        &mut payload,
    )
    .unwrap();
    let mut create_buf = [0u8; 256];
    let mut create = Encoder::new(&mut create_buf, Type::Con, method::POST, 0xb1, b"c").unwrap();
    create.uri_path(Path::parse("/1025").unwrap()).unwrap();
    create
        .option_uint(option::CONTENT_FORMAT, ContentFormat::SenmlCbor.id() as u32)
        .unwrap();
    create.payload(&payload[..payload_len]).unwrap();
    let create_len = create.finish();
    let mut out = [0u8; 256];
    let response = ep
        .receive(
            2,
            sid(1),
            &create_buf[..create_len],
            &mut out,
            &mut FixedRng,
        )
        .unwrap()
        .unwrap();
    let response = Message::decode(response.bytes).unwrap();
    assert_eq!(response.response_code(), codes::CREATED);
    assert!(response
        .options()
        .flatten()
        .any(|(number, value)| { number == option::LOCATION_PATH && value == b"7" }));

    // Reusing the assigned ID is malformed, not an overwrite.
    create_buf[2] = 0;
    create_buf[3] = 0xb2;
    let mut out = [0u8; 256];
    let response = ep
        .receive(
            3,
            sid(1),
            &create_buf[..create_len],
            &mut out,
            &mut FixedRng,
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        Message::decode(response.bytes).unwrap().response_code(),
        codes::BAD_REQUEST
    );

    // A single-instance implementation chooses 0 when the server omits the ID.
    let mut single_buf = [0u8; 128];
    let mut create_single =
        Encoder::new(&mut single_buf, Type::Con, method::POST, 0xb3, b"c").unwrap();
    create_single
        .uri_path(Path::parse("/1026").unwrap())
        .unwrap();
    let single_len = create_single.finish();
    let mut out = [0u8; 256];
    let response = ep
        .receive(
            4,
            sid(1),
            &single_buf[..single_len],
            &mut out,
            &mut FixedRng,
        )
        .unwrap()
        .unwrap();
    assert!(Message::decode(response.bytes)
        .unwrap()
        .options()
        .flatten()
        .any(|(number, value)| number == option::LOCATION_PATH && value == b"0"));

    for (id, path, expected) in [
        (0xb4, "/1025/7", codes::DELETED),
        (0xb5, "/1025/9", codes::NOT_FOUND),
        (0xb6, "/1025/0", codes::METHOD_NOT_ALLOWED),
    ] {
        let mut delete_buf = [0u8; 128];
        let mut delete =
            Encoder::new(&mut delete_buf, Type::Con, method::DELETE, id, b"d").unwrap();
        delete.uri_path(Path::parse(path).unwrap()).unwrap();
        let len = delete.finish();
        let mut out = [0u8; 256];
        let response = ep
            .receive(5, sid(1), &delete_buf[..len], &mut out, &mut FixedRng)
            .unwrap()
            .unwrap();
        assert_eq!(
            Message::decode(response.bytes).unwrap().response_code(),
            expected,
            "{path}"
        );
    }
}

#[test]
fn create_and_delete_queue_registration_updates_but_resource_writes_do_not() {
    let mut dynamic = Dynamic::new(1025, false, &[0]);
    let mut objects: [&mut dyn Object; 1] = [&mut dynamic];
    let client: Client<'_, '_, 1, 4> = Client::new(&mut objects, Policy::default());
    let mut ep: Endpoint<'_, '_, 1, 4> = Endpoint::new(client, "urn:example:model-change");
    ep.add_server(sid(1)).unwrap();
    let mut register_out = [0u8; 512];
    let register = ep
        .handle(0, sid(1), Input::Start, &mut register_out, &mut FixedRng)
        .unwrap()
        .unwrap();
    let mut register_bytes = [0u8; 512];
    register_bytes[..register.bytes.len()].copy_from_slice(register.bytes);
    let register = Message::decode(&register_bytes[..register.bytes.len()]).unwrap();
    let mut accepted = [0u8; 128];
    let accepted_len = register_response(&mut accepted, &register);
    ep.receive(
        1,
        sid(1),
        &accepted[..accepted_len],
        &mut [0u8; 512],
        &mut FixedRng,
    )
    .unwrap();

    let mut create_buf = [0u8; 128];
    let mut create =
        Encoder::new(&mut create_buf, Type::Con, method::POST, 0x700, b"create").unwrap();
    create.uri_path(Path::parse("/1025").unwrap()).unwrap();
    let create_len = create.finish();
    let mut create_out = [0u8; 512];
    let create_response = ep
        .receive(
            2,
            sid(1),
            &create_buf[..create_len],
            &mut create_out,
            &mut FixedRng,
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        Message::decode(create_response.bytes)
            .unwrap()
            .response_code(),
        codes::CREATED
    );
    let mut update_out = [0u8; 512];
    let update = ep
        .poll(2, &mut update_out, &mut FixedRng)
        .unwrap()
        .expect("Create queues an Update after its response");
    let mut update_bytes = [0u8; 512];
    let update_len = update.bytes.len();
    update_bytes[..update_len].copy_from_slice(update.bytes);
    let update = Message::decode(&update_bytes[..update_len]).unwrap();
    assert_eq!(update.code, method::POST);
    assert_eq!(
        update.option_uint(option::CONTENT_FORMAT),
        Some(ContentFormat::LinkFormat.id() as u32)
    );
    assert!(core::str::from_utf8(update.payload)
        .unwrap()
        .contains("</1025/1>"));
    let retry_at = ep.retransmit.wake_at().unwrap();
    let mut retry_out = [0u8; 512];
    let retry = ep
        .poll(retry_at, &mut retry_out, &mut FixedRng)
        .unwrap()
        .expect("the object-list Update is confirmable");
    assert_eq!(retry.bytes, &update_bytes[..update_len]);
    let changed_len = Encoder::respond(&mut accepted, &update, codes::CHANGED, 0)
        .unwrap()
        .finish();
    ep.receive(
        3,
        sid(1),
        &accepted[..changed_len],
        &mut [0u8; 512],
        &mut FixedRng,
    )
    .unwrap();

    let mut write_buf = [0u8; 128];
    let mut write = Encoder::new(&mut write_buf, Type::Con, method::PUT, 0x701, b"write").unwrap();
    write.uri_path(Path::parse("/1025/0/1").unwrap()).unwrap();
    write
        .option_uint(option::CONTENT_FORMAT, ContentFormat::PlainText.id() as u32)
        .unwrap();
    write.payload(b"9").unwrap();
    let write_len = write.finish();
    ep.receive(
        4,
        sid(1),
        &write_buf[..write_len],
        &mut [0u8; 512],
        &mut FixedRng,
    )
    .unwrap();
    assert!(
        ep.poll(4, &mut [0u8; 512], &mut FixedRng)
            .unwrap()
            .is_none(),
        "a value change does not change the registered object list"
    );

    let mut delete_buf = [0u8; 128];
    let mut delete =
        Encoder::new(&mut delete_buf, Type::Con, method::DELETE, 0x702, b"delete").unwrap();
    delete.uri_path(Path::parse("/1025/1").unwrap()).unwrap();
    let delete_len = delete.finish();
    ep.receive(
        5,
        sid(1),
        &delete_buf[..delete_len],
        &mut [0u8; 512],
        &mut FixedRng,
    )
    .unwrap();
    let mut update_out = [0u8; 512];
    let update = ep
        .poll(5, &mut update_out, &mut FixedRng)
        .unwrap()
        .expect("Delete queues an Update after its response");
    let update = Message::decode(update.bytes).unwrap();
    assert!(!core::str::from_utf8(update.payload)
        .unwrap()
        .contains("</1025/1>"));
}

#[test]
fn discover_reproduces_the_example_with_dim_and_server_private_attributes() {
    let mut device = DiscoverDevice;
    let mut objects: [&mut dyn Object; 1] = [&mut device];
    let client: Client<'_, '_, 2, 4> = Client::new(&mut objects, Policy::default());
    let mut ep: Endpoint<'_, '_, 2, 4> = Endpoint::new(client, "urn:example:discover");
    ep.add_server(sid(1)).unwrap();
    ep.add_server(sid(2)).unwrap();

    let mut object_attributes = Attributes::default();
    object_attributes.set("pmin", Some("10")).unwrap();
    ep.attributes
        .set(sid(1), Path::parse("/3").unwrap(), object_attributes)
        .unwrap();
    let mut instance_attributes = Attributes::default();
    instance_attributes.set("pmax", Some("60")).unwrap();
    ep.attributes
        .set(sid(1), Path::parse("/3/0").unwrap(), instance_attributes)
        .unwrap();
    let mut resource_attributes = Attributes::default();
    resource_attributes.set("gt", Some("50")).unwrap();
    resource_attributes.set("lt", Some("42.2")).unwrap();
    ep.attributes
        .set(sid(1), Path::parse("/3/0/7").unwrap(), resource_attributes)
        .unwrap();
    let mut other = Attributes::default();
    other.set("pmin", Some("99")).unwrap();
    ep.attributes
        .set(sid(2), Path::parse("/3").unwrap(), other)
        .unwrap();

    for (id, server, expected) in [
        (
            0xc0,
            sid(1),
            "</3>;pmin=10,</3/0>;pmax=60,</3/0/1>,</3/0/6>;dim=2,</3/0/7>;dim=2;gt=50;lt=42.2",
        ),
        (
            0xc1,
            sid(2),
            "</3>;pmin=99,</3/0>,</3/0/1>,</3/0/6>;dim=2,</3/0/7>;dim=2",
        ),
    ] {
        let mut request_buf = [0u8; 128];
        let mut request = Encoder::new(&mut request_buf, Type::Con, method::GET, id, b"d").unwrap();
        request.uri_path(Path::parse("/3").unwrap()).unwrap();
        request
            .option_uint(option::ACCEPT, ContentFormat::LinkFormat.id() as u32)
            .unwrap();
        let len = request.finish();
        let mut out = [0u8; 512];
        let response = ep
            .receive(1, server, &request_buf[..len], &mut out, &mut FixedRng)
            .unwrap()
            .unwrap();
        let response = Message::decode(response.bytes).unwrap();
        assert_eq!(response.response_code(), codes::CONTENT);
        assert_eq!(
            core::str::from_utf8(response.payload).unwrap(),
            expected,
            "server {server:?}"
        );
    }
}

#[test]
#[cfg(feature = "cbor")]
fn observe_registers_at_every_depth_and_notifies_only_affected_paths() {
    registered!(ep);
    let observations = [
        ("/3", b"o".as_slice()),
        ("/3/0", b"i".as_slice()),
        ("/3/0/0", b"r".as_slice()),
        ("/3/0/6/0", b"x".as_slice()),
    ];
    for (index, (path, token)) in observations.into_iter().enumerate() {
        let mut request_buf = [0u8; 128];
        let mut request = Encoder::new(
            &mut request_buf,
            Type::Con,
            method::GET,
            0x60 + index as u16,
            token,
        )
        .unwrap();
        request.option_uint(option::OBSERVE, 0).unwrap();
        request.uri_path(Path::parse(path).unwrap()).unwrap();
        let n = request.finish();
        let mut out = [0u8; 1024];
        let response = ep
            .receive(
                30 + index as u64,
                sid(1),
                &request_buf[..n],
                &mut out,
                &mut FixedRng,
            )
            .unwrap()
            .unwrap();
        let response = Message::decode(response.bytes).unwrap();
        assert_eq!(response.response_code(), codes::CONTENT, "{path}");
        assert_eq!(response.option_uint(option::OBSERVE), Some(0), "{path}");
        assert_eq!(response.token, token);
    }
    assert_eq!(ep.client().observation_count(), 4);

    // A fifth, distinct observation reaches the const-generic capacity rather than
    // silently evicting one of the four the server believes is active.
    let mut request_buf = [0u8; 128];
    let mut request =
        Encoder::new(&mut request_buf, Type::Con, method::GET, 0x70, b"full").unwrap();
    request.option_uint(option::OBSERVE, 0).unwrap();
    request.uri_path(Path::parse("/3/0/6/1").unwrap()).unwrap();
    let n = request.finish();
    let mut out = [0u8; 1024];
    let response = ep
        .receive(40, sid(1), &request_buf[..n], &mut out, &mut FixedRng)
        .unwrap()
        .unwrap();
    assert_eq!(
        Message::decode(response.bytes).unwrap().response_code(),
        codes::INTERNAL_ERROR
    );
    assert_eq!(ep.client().observation_count(), 4);

    let mut cursor = 0;
    let mut first_notification_id = None;
    for expected_token in [b"o".as_slice(), b"i".as_slice(), b"x".as_slice()] {
        let mut out = [0u8; 1024];
        let notification = ep
            .notify_changed(
                50,
                Path::parse("/3/0/6/0").unwrap(),
                &mut cursor,
                &mut out,
                &mut FixedRng,
            )
            .unwrap()
            .expect("one affected observation");
        let notification = Message::decode(notification.bytes).unwrap();
        assert_eq!(notification.ty, Type::Con);
        assert_eq!(notification.response_code(), codes::CONTENT);
        assert_eq!(notification.token, expected_token);
        assert!(notification.option_uint(option::OBSERVE).is_some());
        first_notification_id.get_or_insert(notification.id);
    }
    let mut out = [0u8; 1024];
    assert!(ep
        .notify_changed(
            50,
            Path::parse("/3/0/6/0").unwrap(),
            &mut cursor,
            &mut out,
            &mut FixedRng,
        )
        .unwrap()
        .is_none());

    let mut out = [0u8; 1024];
    let retransmission = ep
        .poll(2_050, &mut out, &mut FixedRng)
        .unwrap()
        .expect("unacknowledged CON notification must retransmit");
    let retransmission = Message::decode(retransmission.bytes).unwrap();
    assert_eq!(retransmission.id, first_notification_id.unwrap());
    assert_eq!(retransmission.token, b"o");
}

#[test]
fn observe_one_and_rst_both_cancel_and_free_the_slot() {
    registered!(ep);

    let mut observe_buf = [0u8; 128];
    let mut observe =
        Encoder::new(&mut observe_buf, Type::Con, method::GET, 0x80, b"cancel").unwrap();
    observe.option_uint(option::OBSERVE, 0).unwrap();
    observe.uri_path(Path::parse("/3/0/0").unwrap()).unwrap();
    let observe_len = observe.finish();
    let mut out = [0u8; 512];
    ep.receive(
        20,
        sid(1),
        &observe_buf[..observe_len],
        &mut out,
        &mut FixedRng,
    )
    .unwrap();
    assert_eq!(ep.client().observation_count(), 1);

    let mut cancel_buf = [0u8; 128];
    let mut cancel =
        Encoder::new(&mut cancel_buf, Type::Con, method::GET, 0x81, b"cancel").unwrap();
    cancel.option_uint(option::OBSERVE, 1).unwrap();
    cancel.uri_path(Path::parse("/3/0/0").unwrap()).unwrap();
    let cancel_len = cancel.finish();
    let mut out = [0u8; 512];
    let response = ep
        .receive(
            21,
            sid(1),
            &cancel_buf[..cancel_len],
            &mut out,
            &mut FixedRng,
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        Message::decode(response.bytes)
            .unwrap()
            .option_uint(option::OBSERVE),
        None,
        "the cancellation response is an ordinary Read"
    );
    assert_eq!(ep.client().observation_count(), 0);

    // Re-establish, emit one notification, then reject it with an empty RST.
    observe_buf[3] = 0x82;
    let mut out = [0u8; 512];
    ep.receive(
        22,
        sid(1),
        &observe_buf[..observe_len],
        &mut out,
        &mut FixedRng,
    )
    .unwrap();
    let mut cursor = 0;
    let mut out = [0u8; 512];
    let notification = ep
        .notify_changed(
            23,
            Path::parse("/3/0/0").unwrap(),
            &mut cursor,
            &mut out,
            &mut FixedRng,
        )
        .unwrap()
        .unwrap();
    let id = Message::decode(notification.bytes).unwrap().id;
    let rst = [0x70, 0x00, (id >> 8) as u8, id as u8];
    let mut out = [0u8; 64];
    assert!(ep
        .receive(24, sid(1), &rst, &mut out, &mut FixedRng)
        .unwrap()
        .is_none());
    assert_eq!(ep.client().observation_count(), 0);

    // Both cancellations made the only slot reusable.
    observe_buf[3] = 0x83;
    let mut out = [0u8; 512];
    ep.receive(
        25,
        sid(1),
        &observe_buf[..observe_len],
        &mut out,
        &mut FixedRng,
    )
    .unwrap();
    assert_eq!(ep.client().observation_count(), 1);
}

/// Dedup is driven from inside receive, so the caller cannot forget it.
#[test]
fn a_retransmitted_request_is_answered_from_the_cache() {
    registered!(ep);
    let mut request_buf = [0u8; 128];
    let mut enc = Encoder::new(&mut request_buf, Type::Con, method::GET, 0x43, b"t").unwrap();
    enc.uri_path(Path::parse("/3/0/0").unwrap()).unwrap();
    let n = enc.finish();

    let mut out = [0u8; 512];
    let first = ep
        .receive(20, sid(1), &request_buf[..n], &mut out, &mut FixedRng)
        .unwrap()
        .unwrap();
    assert_eq!(
        Message::decode(first.bytes).unwrap().response_code(),
        codes::CONTENT
    );

    let mut out2 = [0u8; 512];
    let second = ep
        .receive(21, sid(1), &request_buf[..n], &mut out2, &mut FixedRng)
        .unwrap()
        .unwrap();
    let response = Message::decode(second.bytes).unwrap();
    assert_eq!(
        response.response_code(),
        codes::CONTENT,
        "the cached code is replayed"
    );
    assert_eq!(response.id, 0x43);
}

/// RFC 7252 §5.4.1: refuse rather than answer a question we did not read.
#[test]
fn an_unknown_critical_option_is_4_02() {
    registered!(ep);
    let mut request_buf = [0u8; 128];
    let mut enc = Encoder::new(&mut request_buf, Type::Con, method::GET, 0x44, b"t").unwrap();
    enc.uri_path(Path::parse("/3/0/0").unwrap()).unwrap();
    enc.option_uint(19, 1).unwrap(); // 19 is odd, so critical, and unassigned
    let n = enc.finish();

    let mut out = [0u8; 512];
    let emit = ep
        .receive(20, sid(1), &request_buf[..n], &mut out, &mut FixedRng)
        .unwrap()
        .unwrap();
    assert_eq!(
        Message::decode(emit.bytes).unwrap().response_code(),
        codes::BAD_OPTION
    );
}

#[test]
fn stale_sensitive_request_is_rejected_until_echo_proves_freshness() {
    registered!(ep);
    ep.require_freshness(Path::parse("/3/0/4").unwrap())
        .unwrap();

    let mut stale = [0u8; 96];
    let mut encoder = Encoder::new(&mut stale, Type::Con, method::POST, 900, b"fresh").unwrap();
    encoder.uri_path(Path::parse("/3/0/4").unwrap()).unwrap();
    let stale_len = encoder.finish();
    let mut challenge_out = [0u8; 128];
    let challenge = ep
        .receive(
            20,
            sid(1),
            &stale[..stale_len],
            &mut challenge_out,
            &mut FixedRng,
        )
        .unwrap()
        .unwrap();
    let challenge = Message::decode(challenge.bytes).unwrap();
    assert_eq!(challenge.response_code(), codes::UNAUTHORIZED);
    let echo = challenge
        .option(option::ECHO)
        .expect("4.01 freshness challenge must carry Echo");
    assert_eq!(echo.len(), 8);

    let mut fresh = [0u8; 112];
    let mut encoder = Encoder::new(&mut fresh, Type::Con, method::POST, 900, b"fresh").unwrap();
    encoder.uri_path(Path::parse("/3/0/4").unwrap()).unwrap();
    encoder.option(option::ECHO, echo).unwrap();
    let fresh_len = encoder.finish();
    let mut changed_out = [0u8; 128];
    let changed = ep
        .receive(
            21,
            sid(1),
            &fresh[..fresh_len],
            &mut changed_out,
            &mut FixedRng,
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        Message::decode(changed.bytes).unwrap().response_code(),
        codes::CHANGED
    );

    let mut replay = [0u8; 112];
    let mut encoder = Encoder::new(&mut replay, Type::Con, method::POST, 901, b"replay").unwrap();
    encoder.uri_path(Path::parse("/3/0/4").unwrap()).unwrap();
    encoder.option(option::ECHO, echo).unwrap();
    let replay_len = encoder.finish();
    let mut rejected_out = [0u8; 128];
    let rejected = ep
        .receive(
            22,
            sid(1),
            &replay[..replay_len],
            &mut rejected_out,
            &mut FixedRng,
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        Message::decode(rejected.bytes).unwrap().response_code(),
        codes::UNAUTHORIZED,
        "a consumed Echo nonce must not authorize a different delayed request"
    );
}

/// Retransmission is driven from poll, not by the caller, and the message ID is
/// preserved so the server recognises it as the same exchange.
#[test]
fn an_unacknowledged_register_is_retransmitted_by_poll() {
    endpoint!(ep);
    let mut out = [0u8; 512];
    let first_id = {
        let emit = ep
            .handle(0, sid(1), Input::Start, &mut out, &mut FixedRng)
            .unwrap()
            .unwrap();
        Message::decode(emit.bytes).unwrap().id
    };

    let due = ep.wake_at().expect("a retransmission timer must be armed");
    let mut out2 = [0u8; 512];
    assert!(
        ep.poll(due - 1, &mut out2, &mut FixedRng)
            .unwrap()
            .is_none(),
        "nothing is due before the timer expires"
    );

    let mut out3 = [0u8; 512];
    let again = ep
        .poll(due, &mut out3, &mut FixedRng)
        .unwrap()
        .expect("the Register must be retransmitted");
    assert_eq!(
        Message::decode(again.bytes).unwrap().id,
        first_id,
        "a retransmission reuses the message ID"
    );
}

#[test]
fn message_ids_increment_and_skip_anything_outstanding() {
    endpoint!(ep);
    let mut out = [0u8; 512];
    let first = {
        let emit = ep
            .handle(0, sid(1), Input::Start, &mut out, &mut FixedRng)
            .unwrap()
            .unwrap();
        Message::decode(emit.bytes).unwrap().id
    };
    // A second exchange must not reuse the ID still in flight.
    let mut out2 = [0u8; 512];
    let second = ep
        .handle(1, sid(1), Input::Start, &mut out2, &mut FixedRng)
        .unwrap()
        .map(|emit| Message::decode(emit.bytes).unwrap().id);
    if let Some(second) = second {
        assert_ne!(first, second);
    }
}

#[test]
fn wake_at_is_the_earliest_of_the_timers() {
    endpoint!(ep);
    assert_eq!(ep.wake_at(), None, "an idle endpoint arms nothing");
    let mut out = [0u8; 512];
    ep.handle(0, sid(1), Input::Start, &mut out, &mut FixedRng)
        .unwrap();
    let at = ep.wake_at().expect("Register arms a timer");
    assert!(at > 0);
}

#[test]
fn endpoint_transfers_block1_and_emits_precise_wire_errors() {
    registered!(ep);
    let payload = b"0='abcdefghijklmnopqrstuvwxyz'";
    let mut receiver = Block1Receiver::new();
    let mut body = [0u8; 64];

    let mut first = [0u8; 96];
    let mut encoder = Encoder::new(&mut first, Type::Con, method::POST, 700, b"block1").unwrap();
    encoder.uri_path(Path::parse("/3/0/4").unwrap()).unwrap();
    let first_block = Block {
        number: 0,
        more: true,
        szx: 0,
    };
    encoder
        .option_uint(option::BLOCK1, first_block.encode().unwrap())
        .unwrap();
    encoder.payload(&payload[..16]).unwrap();
    let first_len = encoder.finish();
    let mut out = [0u8; 256];
    let response = ep
        .receive_blockwise(
            20,
            sid(1),
            &first[..first_len],
            BlockwiseBuffers::new(&mut receiver, &mut body, &mut out).with_max_szx(0),
            &mut FixedRng,
        )
        .unwrap()
        .unwrap();
    let response = Message::decode(response.bytes).unwrap();
    assert_eq!(response.response_code(), codes::CONTINUE);
    assert_eq!(
        response.option_uint(option::BLOCK1),
        Some(first_block.encode().unwrap())
    );

    let mut final_datagram = [0u8; 96];
    let mut encoder =
        Encoder::new(&mut final_datagram, Type::Con, method::POST, 701, b"block1").unwrap();
    encoder.uri_path(Path::parse("/3/0/4").unwrap()).unwrap();
    let final_block = Block {
        number: 1,
        more: false,
        szx: 0,
    };
    encoder
        .option_uint(option::BLOCK1, final_block.encode().unwrap())
        .unwrap();
    encoder.payload(&payload[16..]).unwrap();
    let final_len = encoder.finish();
    let mut out = [0u8; 256];
    let response = ep
        .receive_blockwise(
            21,
            sid(1),
            &final_datagram[..final_len],
            BlockwiseBuffers::new(&mut receiver, &mut body, &mut out).with_max_szx(0),
            &mut FixedRng,
        )
        .unwrap()
        .unwrap();
    let response = Message::decode(response.bytes).unwrap();
    assert_eq!(response.response_code(), codes::CHANGED);
    assert_eq!(
        response.option_uint(option::BLOCK1),
        Some(final_block.encode().unwrap())
    );

    let mut too_large = [0u8; 96];
    let mut encoder = Encoder::new(&mut too_large, Type::Con, method::POST, 702, b"large").unwrap();
    encoder.uri_path(Path::parse("/3/0/4").unwrap()).unwrap();
    encoder
        .option_uint(
            option::BLOCK1,
            Block {
                number: 0,
                more: true,
                szx: 1,
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    encoder.payload(&[b'x'; 32]).unwrap();
    let too_large_len = encoder.finish();
    let mut small_body = [0u8; 16];
    let mut out = [0u8; 128];
    let response = ep
        .receive_blockwise(
            22,
            sid(1),
            &too_large[..too_large_len],
            BlockwiseBuffers::new(&mut receiver, &mut small_body, &mut out).with_max_szx(1),
            &mut FixedRng,
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        Message::decode(response.bytes).unwrap().response_code(),
        codes::ENTITY_TOO_LARGE
    );
}

#[cfg(all(feature = "fota", feature = "objects"))]
#[test]
fn firmware_package_push_uses_caller_owned_block1_and_flash_storage() {
    use crate::objects::{FirmwareState, FirmwareUpdate};

    let mut storage = WireFirmwareStorage {
        bytes: [0; 64],
        len: 0,
    };
    let mut firmware = FirmwareUpdate::new(&mut storage);
    let mut objects: [&mut dyn Object; 1] = [&mut firmware];
    let client: Client<'_, '_, 1, 1> = Client::new(&mut objects, Policy::default());
    let mut endpoint: Endpoint<'_, '_, 1, 1> = Endpoint::new(client, "urn:example:fota-push");
    endpoint.add_server(sid(1)).unwrap();
    let mut register_out = [0u8; 256];
    let register = endpoint
        .handle(0, sid(1), Input::Start, &mut register_out, &mut FixedRng)
        .unwrap()
        .unwrap();
    let register = Message::decode(register.bytes).unwrap();
    let mut accepted = [0u8; 64];
    let accepted_len = register_response(&mut accepted, &register);
    endpoint
        .receive(
            1,
            sid(1),
            &accepted[..accepted_len],
            &mut [0u8; 96],
            &mut FixedRng,
        )
        .unwrap();

    let package = b"firmware-package-over-block1";
    let mut receiver = Block1Receiver::new();
    let mut body = [0u8; 64];
    for (number, bytes, more) in [(0, &package[..16], true), (1, &package[16..], false)] {
        let mut datagram = [0u8; 96];
        let mut encoder =
            Encoder::new(&mut datagram, Type::Con, method::PUT, 900 + number, b"fw").unwrap();
        encoder.uri_path(Path::parse("/5/0/0").unwrap()).unwrap();
        encoder
            .option_uint(option::CONTENT_FORMAT, ContentFormat::Opaque.id() as u32)
            .unwrap();
        encoder
            .option_uint(
                option::BLOCK1,
                Block {
                    number: number as u32,
                    more,
                    szx: 0,
                }
                .encode()
                .unwrap(),
            )
            .unwrap();
        encoder.payload(bytes).unwrap();
        let len = encoder.finish();
        let mut response = [0u8; 128];
        let emit = endpoint
            .receive_blockwise(
                10 + number as Millis,
                sid(1),
                &datagram[..len],
                BlockwiseBuffers::new(&mut receiver, &mut body, &mut response).with_max_szx(0),
                &mut FixedRng,
            )
            .unwrap()
            .unwrap();
        let expected = if more {
            codes::CONTINUE
        } else {
            codes::CHANGED
        };
        assert_eq!(
            Message::decode(emit.bytes).unwrap().response_code(),
            expected
        );
    }
    assert_eq!(
        endpoint
            .client()
            .object(5)
            .unwrap()
            .read(Path::parse("/5/0/3").unwrap()),
        Ok(ResourceValue::Int(FirmwareState::Downloaded as i64))
    );
}

#[test]
fn endpoint_serves_successive_block2_slices() {
    registered!(ep);
    let mut first_payload = [0u8; 16];
    let mut first_len = 0;

    for (index, number) in [0u32, 1].into_iter().enumerate() {
        let mut request = [0u8; 96];
        let mut encoder = Encoder::new(
            &mut request,
            Type::Con,
            method::GET,
            710 + index as u16,
            b"b2",
        )
        .unwrap();
        encoder.uri_path(Path::parse("/3").unwrap()).unwrap();
        encoder
            .option_uint(option::ACCEPT, ContentFormat::LinkFormat.id() as u32)
            .unwrap();
        encoder
            .option_uint(
                option::BLOCK2,
                Block {
                    number,
                    more: false,
                    szx: 0,
                }
                .encode()
                .unwrap(),
            )
            .unwrap();
        let request_len = encoder.finish();
        let mut out = [0u8; 512];
        let response = ep
            .receive(
                30 + index as u64,
                sid(1),
                &request[..request_len],
                &mut out,
                &mut FixedRng,
            )
            .unwrap()
            .unwrap();
        let response = Message::decode(response.bytes).unwrap();
        assert_eq!(response.response_code(), codes::CONTENT);
        let returned = Block::decode(response.option_uint(option::BLOCK2).unwrap()).unwrap();
        assert_eq!(returned.number, number);
        assert_eq!(returned.szx, 0);
        if index == 0 {
            assert!(returned.more);
            first_len = response.payload.len();
            first_payload[..first_len].copy_from_slice(response.payload);
        } else {
            assert_ne!(response.payload, &first_payload[..first_len]);
        }
    }
}

#[test]
fn client_block1_retries_smaller_after_413_and_advances_on_continue() {
    let mut one = Dynamic::new(1000, false, &[0]);
    let mut two = Dynamic::new(1001, false, &[0]);
    let mut three = Dynamic::new(1002, false, &[0]);
    let mut four = Dynamic::new(1003, false, &[0]);
    let mut five = Dynamic::new(1004, false, &[0]);
    let mut six = Dynamic::new(1005, false, &[0]);
    let mut objects: [&mut dyn Object; 6] = [
        &mut one, &mut two, &mut three, &mut four, &mut five, &mut six,
    ];
    let client: Client<'_, '_, 1, 1> = Client::new(&mut objects, Policy::default());
    let mut ep: Endpoint<'_, '_, 1, 1> = Endpoint::new(client, "urn:example:blockwise-register");
    ep.add_server(sid(1)).unwrap();

    let mut out = [0u8; 320];
    let first = ep
        .handle(0, sid(1), Input::Start, &mut out, &mut FixedRng)
        .unwrap()
        .unwrap();
    let mut first_bytes = [0u8; 160];
    first_bytes[..first.bytes.len()].copy_from_slice(first.bytes);
    let first = Message::decode(&first_bytes[..first.bytes.len()]).unwrap();
    let offered = Block::decode(first.option_uint(option::BLOCK1).unwrap()).unwrap();
    assert!(offered.more);
    assert_eq!(offered.number, 0);

    let mut response = [0u8; 64];
    let mut encoder = Encoder::respond(&mut response, &first, codes::ENTITY_TOO_LARGE, 0).unwrap();
    let smaller = Block {
        number: 0,
        more: true,
        szx: offered.szx - 1,
    };
    encoder
        .option_uint(option::BLOCK1, smaller.encode().unwrap())
        .unwrap();
    let response_len = encoder.finish();
    let mut out = [0u8; 320];
    let retry = ep
        .receive(
            1,
            sid(1),
            &response[..response_len],
            &mut out,
            &mut FixedRng,
        )
        .unwrap()
        .unwrap();
    let mut retry_bytes = [0u8; 160];
    retry_bytes[..retry.bytes.len()].copy_from_slice(retry.bytes);
    let retry = Message::decode(&retry_bytes[..retry.bytes.len()]).unwrap();
    let retried = Block::decode(retry.option_uint(option::BLOCK1).unwrap()).unwrap();
    assert_eq!(retried.number, 0);
    assert_eq!(retried.szx, smaller.szx);
    assert_eq!(retry.token, first.token);
    assert_ne!(retry.id, first.id);

    let mut response = [0u8; 64];
    let mut encoder = Encoder::respond(&mut response, &retry, codes::CONTINUE, 0).unwrap();
    encoder
        .option_uint(option::BLOCK1, retried.encode().unwrap())
        .unwrap();
    let response_len = encoder.finish();
    let mut out = [0u8; 320];
    let next = ep
        .receive(
            2,
            sid(1),
            &response[..response_len],
            &mut out,
            &mut FixedRng,
        )
        .unwrap()
        .unwrap();
    let next = Message::decode(next.bytes).unwrap();
    let next_block = Block::decode(next.option_uint(option::BLOCK1).unwrap()).unwrap();
    assert_eq!(next_block.number, 1);
    assert_eq!(next_block.szx, smaller.szx);
    assert_eq!(next.token, first.token);
}

/// The scratch convention: every byte comes from the caller, and the type says how
/// much of a buffer survives it.
#[test]
fn the_scratch_reservation_is_reported_to_the_caller() {
    assert_eq!(Endpoint::<1, 4>::max_message_len(512), 256);
    assert_eq!(Endpoint::<1, 4>::max_message_len(1024), 512);
}

/// A buffer too small to hold the message must be reported, not silently truncated
/// into a message the server would reject.
#[test]
fn a_short_buffer_is_reported() {
    endpoint!(ep);
    let mut out = [0u8; 32];
    assert!(ep
        .handle(0, sid(1), Input::Start, &mut out, &mut FixedRng)
        .is_err());
}
