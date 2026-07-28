//! Authorisation, per Core 1.2.2 §8 (Access Control).
//!
//! LwM2M expresses authorisation through the Access Control object `/2`: one instance per
//! protected target, carrying a multiple-instance ACL resource whose *resource instance ID
//! is the Short Server ID* and whose value is a rights bitmask, plus an owner.
//!
//! This module models that directly rather than inventing a parallel scheme, so the
//! `/2` object implementation (M9) becomes a thin view over [`AclTable`] instead of a
//! second source of truth.
//!
//! Access Control is *conditionally* mandatory: required once more than one LwM2M Server
//! is configured. [`SingleServer`] is the legal degenerate case.

use crate::model::{
    Access, DataType, Object, ObjectVersion, Operation, ResourceDef, ResourceValue,
};
use crate::{Error, Path};
use core::cell::RefCell;

/// Short Server ID, as used in the Server object `/1` and as ACL resource instance IDs.
///
/// Valid range is 1..=65534: 0 is not a valid Short Server ID and 65535 is the reserved
/// MAX-ID. Construction is checked so an invalid ID cannot reach an authorisation
/// decision.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
pub struct ServerId(u16);

impl ServerId {
    /// Create a Short Server ID, rejecting 0 and 65535.
    pub fn new(id: u16) -> Result<ServerId, Error> {
        if id == 0 || id == crate::path::RESERVED_ID {
            return Err(Error::Malformed);
        }
        Ok(ServerId(id))
    }

    /// The numeric value.
    pub fn get(self) -> u16 {
        self.0
    }
}

/// Rights bitmask, with the bit values defined by the ACL resource of object `/2`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Rights(u16);

impl Rights {
    /// Read, Observe, Write-Attributes, Discover.
    pub const READ: Rights = Rights(1);
    /// Write.
    pub const WRITE: Rights = Rights(2);
    /// Execute.
    pub const EXECUTE: Rights = Rights(4);
    /// Delete.
    pub const DELETE: Rights = Rights(8);
    /// Create.
    pub const CREATE: Rights = Rights(16);
    /// No rights at all.
    pub const NONE: Rights = Rights(0);

    /// Every right. Convenient for the owner and for single-server deployments.
    pub const ALL: Rights = Rights(1 | 2 | 4 | 8 | 16);

    /// Build from the raw bitmask stored in the ACL resource.
    pub fn from_bits(bits: u16) -> Rights {
        Rights(bits & Rights::ALL.0)
    }

    /// The raw bitmask, for writing back into the ACL resource.
    pub fn bits(self) -> u16 {
        self.0
    }

    /// Union of two rights sets.
    pub fn union(self, other: Rights) -> Rights {
        Rights(self.0 | other.0)
    }

    /// Whether every right in `needed` is present.
    pub fn contains(self, needed: Rights) -> bool {
        self.0 & needed.0 == needed.0
    }

    /// The right required to perform `op`.
    ///
    /// Note the grouping: Discover and Write-Attributes are governed by READ, not by
    /// WRITE — a server able to read a resource may inspect and set its reporting
    /// attributes. That is §8.2.2's grouping, not an approximation.
    pub fn required_for(op: Operation) -> Rights {
        match op {
            Operation::Read | Operation::Discover | Operation::WriteAttributes => Rights::READ,
            Operation::Write => Rights::WRITE,
            Operation::Execute => Rights::EXECUTE,
            Operation::Delete => Rights::DELETE,
            Operation::Create => Rights::CREATE,
        }
    }
}

/// What an authorisation decision is about: an object, or one of its instances.
///
/// Resource-level paths resolve to their containing instance, because LwM2M places ACLs
/// on instances and objects — never on individual resources.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Target {
    /// Object ID.
    pub object: u16,
    /// Instance ID, or `None` for the object itself (the Create and object-Discover case).
    pub instance: Option<u16>,
}

impl Target {
    /// The instance-level target.
    pub fn instance(object: u16, instance: u16) -> Target {
        Target {
            object,
            instance: Some(instance),
        }
    }

    /// The object-level target.
    pub fn object(object: u16) -> Target {
        Target {
            object,
            instance: None,
        }
    }
}

/// Authorisation policy.
///
/// A trait rather than a concrete type so that the single-server case compiles to nothing
/// (see [`SingleServer`]) while a multi-server deployment pays only for what it uses.
pub trait AccessControl {
    /// Whether `server` may perform `op` on `target`.
    fn allows(&self, server: ServerId, target: Target, op: Operation) -> bool;

    /// The Access Control Owner for `target`, if one is recorded.
    ///
    /// The owner is the only server permitted to modify the target's ACL (§8.2.1); the
    /// default returns `None`, meaning "no owner recorded".
    fn owner(&self, target: Target) -> Option<ServerId> {
        let _ = target;
        None
    }

    /// Associate a newly created Object Instance with the creating Server.
    fn created(&mut self, target: Target, owner: ServerId) -> Result<(), Error> {
        let _ = (target, owner);
        Ok(())
    }

    /// Forget policy attached to a deleted Object Instance.
    fn forget(&mut self, target: Target) {
        let _ = target;
    }
}

/// Permit everything.
///
/// Legal exactly when a single LwM2M Server is configured, which is when object `/2` is
/// not required. Zero-sized, so the checks vanish at `opt-level`.
#[derive(Clone, Copy, Debug, Default)]
pub struct SingleServer;

impl AccessControl for SingleServer {
    fn allows(&self, _server: ServerId, _target: Target, _op: Operation) -> bool {
        true
    }
}

/// Deny everything. Useful as a test default and as a safe initial state before bootstrap
/// has populated the ACLs.
#[derive(Clone, Copy, Debug, Default)]
pub struct DenyAll;

impl AccessControl for DenyAll {
    fn allows(&self, _server: ServerId, _target: Target, _op: Operation) -> bool {
        false
    }
}

/// One ACL grant: rights held by a specific server, or the default for unlisted servers.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Grant {
    target: Target,
    /// `None` is the default ACL — ACL resource instance 0 in object `/2`.
    subject: Option<ServerId>,
    rights: Rights,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct AclRecord {
    instance: u16,
    target: Target,
    /// `None` represents MAX_ID: bootstrap-owned and not writable through DM.
    owner: Option<ServerId>,
}

/// A fixed-capacity ACL table: the storage behind object `/2`.
///
/// Flat rather than nested (one grant per row, instead of per-target sub-tables) so there
/// is a single const generic and no nested arrays. `N` bounds the total number of grants,
/// which is what a device's RAM budget actually cares about.
#[derive(Clone, Debug)]
pub struct AclTable<const N: usize> {
    grants: [Option<Grant>; N],
    records: [Option<AclRecord>; N],
}

impl<const N: usize> Default for AclTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> AclTable<N> {
    /// An empty table. With no grants and no owner, every request is denied.
    pub const fn new() -> Self {
        AclTable {
            grants: [None; N],
            records: [None; N],
        }
    }

    /// Grant `rights` to `server` on `target`, replacing any existing grant for that pair.
    pub fn grant(&mut self, target: Target, server: ServerId, rights: Rights) -> Result<(), Error> {
        self.put(target, Some(server), rights)
    }

    /// Set the default rights for servers with no explicit grant — ACL instance 0.
    pub fn grant_default(&mut self, target: Target, rights: Rights) -> Result<(), Error> {
        self.put(target, None, rights)
    }

    fn put(
        &mut self,
        target: Target,
        subject: Option<ServerId>,
        rights: Rights,
    ) -> Result<(), Error> {
        let entry = Grant {
            target,
            subject,
            rights,
        };
        if let Some(slot) = self
            .grants
            .iter_mut()
            .find(|g| matches!(g, Some(x) if x.target == target && x.subject == subject))
        {
            *slot = Some(entry);
            return Ok(());
        }
        let index = self
            .grants
            .iter()
            .position(Option::is_none)
            .ok_or(Error::CapacityExceeded)?;
        self.ensure_record(target)?;
        self.grants[index] = Some(entry);
        Ok(())
    }

    /// Record the Access Control Owner for `target`.
    pub fn set_owner(&mut self, target: Target, server: ServerId) -> Result<(), Error> {
        let index = self.ensure_record(target)?;
        if let Some(record) = self.records[index].as_mut() {
            record.owner = Some(server);
        }
        Ok(())
    }

    /// Mark `target` as managed only through Bootstrap (owner MAX_ID=65535).
    pub fn set_bootstrap_owner(&mut self, target: Target) -> Result<(), Error> {
        let index = self.ensure_record(target)?;
        if let Some(record) = self.records[index].as_mut() {
            record.owner = None;
        }
        Ok(())
    }

    fn ensure_record(&mut self, target: Target) -> Result<usize, Error> {
        if let Some(index) = self
            .records
            .iter()
            .position(|record| record.is_some_and(|record| record.target == target))
        {
            return Ok(index);
        }
        let instance = (0..crate::path::RESERVED_ID)
            .find(|candidate| {
                !self
                    .records
                    .iter()
                    .flatten()
                    .any(|record| record.instance == *candidate)
            })
            .ok_or(Error::CapacityExceeded)?;
        let index = self
            .records
            .iter()
            .position(Option::is_none)
            .ok_or(Error::CapacityExceeded)?;
        self.records[index] = Some(AclRecord {
            instance,
            target,
            owner: None,
        });
        Ok(index)
    }

    /// Remove every grant and the owner for `target`. Called when an instance is deleted,
    /// so a recreated instance cannot inherit the previous one's rights.
    pub fn forget(&mut self, target: Target) {
        for slot in self.grants.iter_mut() {
            if matches!(slot, Some(g) if g.target == target) {
                *slot = None;
            }
        }
        for slot in self.records.iter_mut() {
            if matches!(slot, Some(record) if record.target == target) {
                *slot = None;
            }
        }
    }

    /// Rights held by `server` on `target`, following §8.2.1's resolution order:
    /// explicit grant; otherwise full rights for the owner; otherwise the default ACL;
    /// otherwise nothing.
    pub fn rights(&self, server: ServerId, target: Target) -> Rights {
        let explicit = self.find(target, Some(server));
        if let Some(rights) = explicit {
            return rights;
        }
        if self.owner(target) == Some(server) {
            return Rights::ALL;
        }
        if let Some(rights) = self.find(target, None) {
            return rights;
        }
        Rights::NONE
    }

    fn find(&self, target: Target, subject: Option<ServerId>) -> Option<Rights> {
        self.grants
            .iter()
            .flatten()
            .find(|g| g.target == target && g.subject == subject)
            .map(|g| g.rights)
    }

    /// Number of grants stored, for capacity diagnostics.
    pub fn len(&self) -> usize {
        self.grants.iter().flatten().count()
    }

    /// Whether no grants are stored.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn record_by_instance(&self, instance: u16) -> Option<AclRecord> {
        self.records
            .iter()
            .flatten()
            .find(|record| record.instance == instance)
            .copied()
    }

    fn record_at(&self, index: usize) -> Option<AclRecord> {
        let mut after = None;
        for _ in 0..=index {
            after = self
                .records
                .iter()
                .flatten()
                .filter(|record| after.is_none_or(|previous| record.instance > previous))
                .map(|record| record.instance)
                .min();
        }
        self.record_by_instance(after?)
    }

    fn grant_at(&self, target: Target, index: usize) -> Option<Grant> {
        let mut after = None;
        for _ in 0..=index {
            after = self
                .grants
                .iter()
                .flatten()
                .filter(|grant| grant.target == target)
                .map(|grant| grant.subject.map_or(0, ServerId::get))
                .filter(|subject| after.is_none_or(|previous| *subject > previous))
                .min();
        }
        let subject = after?;
        self.grants
            .iter()
            .flatten()
            .find(|grant| {
                grant.target == target && grant.subject.map_or(0, ServerId::get) == subject
            })
            .copied()
    }

    fn grant_count(&self, target: Target) -> usize {
        self.grants
            .iter()
            .flatten()
            .filter(|grant| grant.target == target)
            .count()
    }
}

impl<const N: usize> AccessControl for AclTable<N> {
    fn allows(&self, server: ServerId, target: Target, op: Operation) -> bool {
        self.rights(server, target)
            .contains(Rights::required_for(op))
    }

    fn owner(&self, target: Target) -> Option<ServerId> {
        self.records
            .iter()
            .flatten()
            .find(|record| record.target == target)
            .and_then(|record| record.owner)
    }

    fn created(&mut self, target: Target, owner: ServerId) -> Result<(), Error> {
        self.set_owner(target, owner)
    }

    fn forget(&mut self, target: Target) {
        AclTable::forget(self, target);
    }
}

/// Shared bounded ACL state used simultaneously by enforcement and Object `/2`.
///
/// Interior mutability is limited to this protocol-owned table. It permits an
/// [`Endpoint`](crate::Endpoint) to hold `&AclStore` as its authorization policy while
/// [`AccessControlObject`] is held mutably in the Object registry, without duplicating
/// grants or using unsafe aliasing.
pub struct AclStore<const N: usize> {
    table: RefCell<AclTable<N>>,
}

impl<const N: usize> Default for AclStore<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> AclStore<N> {
    /// Empty, deny-by-default ACL state.
    pub const fn new() -> Self {
        Self {
            table: RefCell::new(AclTable::new()),
        }
    }

    /// Grant rights to one Server, creating a bootstrap-owned `/2` record if needed.
    pub fn grant(&self, target: Target, server: ServerId, rights: Rights) -> Result<(), Error> {
        self.table.borrow_mut().grant(target, server, rights)
    }

    /// Set default rights (ACL Resource Instance 0).
    pub fn grant_default(&self, target: Target, rights: Rights) -> Result<(), Error> {
        self.table.borrow_mut().grant_default(target, rights)
    }

    /// Set the Access Control Owner to an LwM2M Server.
    pub fn set_owner(&self, target: Target, server: ServerId) -> Result<(), Error> {
        self.table.borrow_mut().set_owner(target, server)
    }

    /// Set the owner to MAX_ID, restricting management to Bootstrap.
    pub fn set_bootstrap_owner(&self, target: Target) -> Result<(), Error> {
        self.table.borrow_mut().set_bootstrap_owner(target)
    }

    /// Resolve current rights for diagnostics and tests.
    pub fn rights(&self, server: ServerId, target: Target) -> Rights {
        self.table.borrow().rights(server, target)
    }
}

impl<const N: usize> AccessControl for &AclStore<N> {
    fn allows(&self, server: ServerId, target: Target, op: Operation) -> bool {
        let table = self.table.borrow();
        if target.object == 2 {
            return match target.instance {
                None => matches!(op, Operation::Read | Operation::Discover),
                Some(instance) => {
                    let Some(record) = table.record_by_instance(instance) else {
                        return false;
                    };
                    match op {
                        Operation::Read | Operation::Discover | Operation::WriteAttributes => true,
                        Operation::Write | Operation::Delete => record.owner == Some(server),
                        Operation::Create | Operation::Execute => false,
                    }
                }
            };
        }
        table.allows(server, target, op)
    }

    fn owner(&self, target: Target) -> Option<ServerId> {
        self.table.borrow().owner(target)
    }

    fn created(&mut self, target: Target, owner: ServerId) -> Result<(), Error> {
        self.table.borrow_mut().set_owner(target, owner)
    }

    fn forget(&mut self, target: Target) {
        self.table.borrow_mut().forget(target);
    }
}

const ACCESS_CONTROL_RESOURCES: &[ResourceDef] = &[
    ResourceDef {
        id: 0,
        access: Access::R,
        multiple: false,
        ty: DataType::Integer,
    },
    ResourceDef {
        id: 1,
        access: Access::R,
        multiple: false,
        ty: DataType::Integer,
    },
    ResourceDef {
        id: 2,
        access: Access::RW,
        multiple: true,
        ty: DataType::Integer,
    },
    ResourceDef {
        id: 3,
        access: Access::RW,
        multiple: false,
        ty: DataType::Integer,
    },
];

/// Server-visible LwM2M Access Control Object `/2`, backed by an [`AclStore`].
pub struct AccessControlObject<'a, const N: usize> {
    store: &'a AclStore<N>,
}

impl<'a, const N: usize> AccessControlObject<'a, N> {
    /// Expose `store` through the Object registry.
    pub const fn new(store: &'a AclStore<N>) -> Self {
        Self { store }
    }

    fn record(&self, instance: u16) -> Result<AclRecord, Error> {
        self.store
            .table
            .borrow()
            .record_by_instance(instance)
            .ok_or(Error::NotFound)
    }
}

impl<const N: usize> Object for AccessControlObject<'_, N> {
    fn id(&self) -> u16 {
        2
    }

    fn version(&self) -> ObjectVersion {
        ObjectVersion::new(1, 1)
    }

    fn instances(&self) -> &[u16] {
        // Dynamic enumeration uses instance_count/instance_at below.
        &[]
    }

    fn instance_count(&self) -> usize {
        self.store.table.borrow().records.iter().flatten().count()
    }

    fn instance_at(&self, index: usize) -> Option<u16> {
        self.store
            .table
            .borrow()
            .record_at(index)
            .map(|record| record.instance)
    }

    fn resources(&self) -> &[ResourceDef] {
        ACCESS_CONTROL_RESOURCES
    }

    fn read(&self, path: Path) -> Result<ResourceValue<'_>, Error> {
        let record = self.record(path.instance().ok_or(Error::NotFound)?)?;
        match (path.resource(), path.resource_instance()) {
            (Some(0), None) => Ok(ResourceValue::Int(record.target.object as i64)),
            (Some(1), None) => Ok(ResourceValue::Int(
                record.target.instance.unwrap_or(crate::path::RESERVED_ID) as i64,
            )),
            (Some(2), Some(subject)) => {
                let subject = (subject != 0).then(|| ServerId::new(subject)).transpose()?;
                let rights = self
                    .store
                    .table
                    .borrow()
                    .find(record.target, subject)
                    .ok_or(Error::NotFound)?;
                Ok(ResourceValue::Int(rights.bits() as i64))
            }
            (Some(3), None) => Ok(ResourceValue::Int(
                record.owner.map_or(crate::path::RESERVED_ID, ServerId::get) as i64,
            )),
            _ => Err(Error::NotFound),
        }
    }

    fn validate_write(&self, path: Path, value: ResourceValue<'_>) -> Result<(), Error> {
        let value = match value {
            ResourceValue::Int(value) => u16::try_from(value).map_err(|_| Error::Malformed)?,
            ResourceValue::Uint(value) => u16::try_from(value).map_err(|_| Error::Malformed)?,
            _ => return Err(Error::TypeMismatch),
        };
        self.record(path.instance().ok_or(Error::NotFound)?)?;
        match (path.resource(), path.resource_instance()) {
            (Some(2), Some(subject)) if value <= Rights::ALL.bits() => {
                if subject != 0 {
                    ServerId::new(subject)?;
                }
                Ok(())
            }
            (Some(3), None) => {
                if value != crate::path::RESERVED_ID {
                    ServerId::new(value)?;
                }
                Ok(())
            }
            _ => Err(Error::NotAllowed),
        }
    }

    fn write(&mut self, path: Path, value: ResourceValue<'_>) -> Result<(), Error> {
        self.validate_write(path, value)?;
        // `validate_write` above performed exactly this conversion, checked. Repeating it
        // checked rather than as a cast keeps the range invariant in this function instead
        // of in a caller three lines up.
        let value = match value {
            ResourceValue::Int(value) => u16::try_from(value).map_err(|_| Error::Malformed)?,
            ResourceValue::Uint(value) => u16::try_from(value).map_err(|_| Error::Malformed)?,
            _ => return Err(Error::TypeMismatch),
        };
        let instance = path.instance().ok_or(Error::NotFound)?;
        let record = self.record(instance)?;
        let mut table = self.store.table.borrow_mut();
        match (path.resource(), path.resource_instance()) {
            (Some(2), Some(0)) => table.grant_default(record.target, Rights::from_bits(value)),
            (Some(2), Some(subject)) => table.grant(
                record.target,
                ServerId::new(subject)?,
                Rights::from_bits(value),
            ),
            (Some(3), None) => {
                let slot = table
                    .records
                    .iter_mut()
                    .flatten()
                    .find(|candidate| candidate.instance == instance)
                    .ok_or(Error::NotFound)?;
                slot.owner = if value == crate::path::RESERVED_ID {
                    None
                } else {
                    Some(ServerId::new(value)?)
                };
                Ok(())
            }
            _ => Err(Error::NotAllowed),
        }
    }

    fn resource_instances(&self, _path: Path) -> &[u16] {
        &[]
    }

    fn resource_instance_count(&self, path: Path) -> usize {
        let Some(instance) = path.instance() else {
            return 0;
        };
        let table = self.store.table.borrow();
        let Some(record) = table.record_by_instance(instance) else {
            return 0;
        };
        table.grant_count(record.target)
    }

    fn resource_instance_at(&self, path: Path, index: usize) -> Option<u16> {
        let record = self
            .store
            .table
            .borrow()
            .record_by_instance(path.instance()?)?;
        self.store
            .table
            .borrow()
            .grant_at(record.target, index)
            .map(|grant| grant.subject.map_or(0, ServerId::get))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sid(n: u16) -> ServerId {
        ServerId::new(n).unwrap()
    }

    #[test]
    fn server_ids_reject_reserved_values() {
        assert_eq!(ServerId::new(0), Err(Error::Malformed));
        assert_eq!(ServerId::new(65535), Err(Error::Malformed));
        assert_eq!(sid(1).get(), 1);
        assert_eq!(sid(65534).get(), 65534);
    }

    #[test]
    fn rights_bitmask_matches_object_2_encoding() {
        assert_eq!(Rights::READ.bits(), 1);
        assert_eq!(Rights::WRITE.bits(), 2);
        assert_eq!(Rights::EXECUTE.bits(), 4);
        assert_eq!(Rights::DELETE.bits(), 8);
        assert_eq!(Rights::CREATE.bits(), 16);
        assert_eq!(Rights::ALL.bits(), 31);
        // Unknown bits are discarded rather than trusted.
        assert_eq!(Rights::from_bits(0xFFFF), Rights::ALL);
        assert_eq!(Rights::from_bits(0b101).bits(), 5);
    }

    #[test]
    fn discover_and_write_attributes_need_read_not_write() {
        assert_eq!(Rights::required_for(Operation::Discover), Rights::READ);
        assert_eq!(
            Rights::required_for(Operation::WriteAttributes),
            Rights::READ
        );
        assert_eq!(Rights::required_for(Operation::Write), Rights::WRITE);
        assert_eq!(Rights::required_for(Operation::Create), Rights::CREATE);
        assert_eq!(Rights::required_for(Operation::Delete), Rights::DELETE);
    }

    #[test]
    fn single_server_permits_everything() {
        let ac = SingleServer;
        assert!(ac.allows(sid(1), Target::instance(3, 0), Operation::Write));
        assert!(ac.allows(sid(999), Target::object(3), Operation::Create));
    }

    #[test]
    fn empty_table_denies() {
        let acl = AclTable::<4>::new();
        assert!(acl.is_empty());
        assert!(!acl.allows(sid(1), Target::instance(3, 0), Operation::Read));
        assert_eq!(acl.rights(sid(1), Target::instance(3, 0)), Rights::NONE);
    }

    #[test]
    fn resolution_order_explicit_owner_default_deny() {
        let mut acl = AclTable::<8>::new();
        let t = Target::instance(3, 0);

        // Default grants read to everyone.
        acl.grant_default(t, Rights::READ).unwrap();
        assert!(acl.allows(sid(7), t, Operation::Read));
        assert!(!acl.allows(sid(7), t, Operation::Write));

        // An explicit grant overrides the default — including downward.
        acl.grant(t, sid(7), Rights::NONE).unwrap();
        assert!(
            !acl.allows(sid(7), t, Operation::Read),
            "explicit empty grant must beat a permissive default"
        );
        // Other servers still get the default.
        assert!(acl.allows(sid(8), t, Operation::Read));

        // The owner gets everything when it has no grant of its own, even when a
        // restrictive default exists.
        acl.set_owner(t, sid(9)).unwrap();
        assert_eq!(acl.owner(t), Some(sid(9)));
        assert!(
            acl.allows(sid(9), t, Operation::Delete),
            "owner fallback precedes the default ACL"
        );
        acl.grant(t, sid(9), Rights::NONE).unwrap();
        assert!(
            !acl.allows(sid(9), t, Operation::Delete),
            "an explicit owner ACL overrides owner fallback"
        );
        assert!(
            acl.allows(sid(10), t, Operation::Read),
            "a non-owner with no explicit grant gets the default"
        );
    }

    #[test]
    fn grants_are_per_target() {
        let mut acl = AclTable::<8>::new();
        acl.grant(Target::instance(3, 0), sid(1), Rights::ALL)
            .unwrap();
        assert!(acl.allows(sid(1), Target::instance(3, 0), Operation::Write));
        assert!(
            !acl.allows(sid(1), Target::instance(3, 1), Operation::Write),
            "sibling instance is a different target"
        );
        assert!(
            !acl.allows(sid(1), Target::object(3), Operation::Create),
            "object-level target is distinct from instance-level"
        );
    }

    #[test]
    fn regrant_replaces_rather_than_accumulating() {
        let mut acl = AclTable::<4>::new();
        let t = Target::instance(1, 0);
        acl.grant(t, sid(1), Rights::READ).unwrap();
        acl.grant(t, sid(1), Rights::WRITE).unwrap();
        assert_eq!(acl.len(), 1, "same (target, server) reuses its slot");
        assert!(!acl.allows(sid(1), t, Operation::Read));
        assert!(acl.allows(sid(1), t, Operation::Write));
    }

    #[test]
    fn capacity_is_bounded_and_reported() {
        let mut acl = AclTable::<2>::new();
        acl.grant(Target::instance(3, 0), sid(1), Rights::READ)
            .unwrap();
        acl.grant(Target::instance(3, 1), sid(1), Rights::READ)
            .unwrap();
        assert_eq!(
            acl.grant(Target::instance(3, 2), sid(1), Rights::READ),
            Err(Error::CapacityExceeded)
        );
        assert_eq!(acl.len(), 2);

        let mut grants_full = AclTable::<2>::new();
        let one_target = Target::instance(3, 0);
        grants_full.grant(one_target, sid(1), Rights::READ).unwrap();
        grants_full.grant(one_target, sid(2), Rights::READ).unwrap();
        assert_eq!(
            grants_full.grant(Target::instance(3, 1), sid(1), Rights::READ),
            Err(Error::CapacityExceeded)
        );
        assert_eq!(
            grants_full.records.iter().flatten().count(),
            1,
            "a failed grant must not leave an empty server-visible ACL record"
        );
    }

    #[test]
    fn deleting_an_instance_forgets_its_rights() {
        let mut acl = AclTable::<8>::new();
        let t = Target::instance(3, 0);
        acl.grant(t, sid(1), Rights::ALL).unwrap();
        acl.set_owner(t, sid(1)).unwrap();

        acl.forget(t);

        assert!(acl.is_empty());
        assert_eq!(acl.owner(t), None);
        assert!(
            !acl.allows(sid(1), t, Operation::Read),
            "a recreated instance must not inherit the old rights"
        );
    }

    #[test]
    fn object_level_and_bootstrap_owned_records_preserve_max_id() {
        let store = AclStore::<4>::new();
        let target = Target::object(44);
        store.grant(target, sid(1), Rights::CREATE).unwrap();
        store.set_bootstrap_owner(target).unwrap();
        let object = AccessControlObject::new(&store);

        assert_eq!(object.instance_count(), 1);
        assert_eq!(
            object.read(Path::parse("/2/0/0").unwrap()).unwrap(),
            ResourceValue::Int(44)
        );
        assert_eq!(
            object.read(Path::parse("/2/0/1").unwrap()).unwrap(),
            ResourceValue::Int(crate::path::RESERVED_ID as i64)
        );
        assert_eq!(
            object.read(Path::parse("/2/0/3").unwrap()).unwrap(),
            ResourceValue::Int(crate::path::RESERVED_ID as i64)
        );
        assert!(
            !(&store).allows(sid(1), Target::instance(2, 0), Operation::Write),
            "MAX_ID owner restricts Access Control management to Bootstrap"
        );
    }

    #[test]
    fn deny_all_denies() {
        let ac = DenyAll;
        assert!(!ac.allows(sid(1), Target::object(3), Operation::Read));
        assert_eq!(ac.owner(Target::object(3)), None);
    }
}
