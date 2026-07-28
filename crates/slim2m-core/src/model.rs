//! The LwM2M data model: resource values and the [`Object`] trait your application
//! implements.

use crate::{Error, Path};

/// A single resource value.
///
/// Borrows rather than owns, so reading a string resource costs no copy and no
/// allocation. The lifetime ties the value to the object it was read from, which
/// is what stops you holding a stale `&str` across a write.
///
/// Corresponds to the LwM2M data types in Core 1.2.2 §C.
#[derive(Clone, Copy, PartialEq, Debug)]
#[non_exhaustive]
pub enum ResourceValue<'a> {
    /// Boolean.
    Bool(bool),
    /// Signed integer. LwM2M Integer is up to 64-bit.
    Int(i64),
    /// Unsigned integer, used by a few objects (e.g. Firmware Update offsets).
    Uint(u64),
    /// Double-precision float.
    ///
    /// Note for MCU targets: touching this variant links software floating point.
    /// Objects that can avoid it should.
    Float(f64),
    /// UTF-8 string.
    Str(&'a str),
    /// Opaque bytes.
    Opaque(&'a [u8]),
    /// Seconds since the Unix epoch.
    Time(i64),
    /// Object link — a reference to another object instance.
    ///
    /// A link referencing no instance carries two MAX-ID (65535) values: the null link.
    ObjLink {
        /// Target object ID.
        object: u16,
        /// Target instance ID.
        instance: u16,
    },
    /// CoRE Link (RFC 6690) — a reference to resources and their attributes.
    ///
    /// Spelled `Corelnk` in the specification's data-type table (Core 1.2.2 Appendix C).
    /// Mandatory: the Client must support the CoRE Link format (§7.5), and it is also the
    /// encoding of the Register payload's object list and of Discover responses.
    CoreLink(&'a str),
}

/// Whether a resource can be read, written, executed, or some combination.
///
/// Enforced by the core before dispatching to your [`Object`], so an
/// execute-only resource cannot be read even if your `read` would have answered.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Access {
    /// Server may Read and Observe.
    pub read: bool,
    /// Server may Write.
    pub write: bool,
    /// Server may Execute.
    pub execute: bool,
}

impl Access {
    /// Write-only, for secrets or streamed payloads that must never be exposed.
    pub const W: Access = Access {
        read: false,
        write: true,
        execute: false,
    };
    /// Read-only, the common case for sensor values.
    pub const R: Access = Access {
        read: true,
        write: false,
        execute: false,
    };
    /// Read/write, for configuration.
    pub const RW: Access = Access {
        read: true,
        write: true,
        execute: false,
    };
    /// Execute-only, for commands such as Device Reboot (`/3/0/4`).
    pub const E: Access = Access {
        read: false,
        write: false,
        execute: true,
    };
}

/// The LwM2M data type of a resource (Core 1.2.2 Appendix C).
///
/// Carried in [`ResourceDef`] because decoding an incoming value requires knowing the
/// target type: plain text `"1"` is the boolean true, the integer one, or the string
/// `"1"` depending entirely on this.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DataType {
    /// UTF-8 string.
    String,
    /// Signed integer, 8–64 bit.
    Integer,
    /// Unsigned integer, 8–64 bit.
    Unsigned,
    /// 32- or 64-bit float.
    Float,
    /// Boolean.
    Boolean,
    /// Binary octets.
    Opaque,
    /// Unix time, as seconds.
    Time,
    /// Object link.
    ObjLink,
    /// CoRE Link.
    CoreLink,
    /// No type: execute-only resources.
    None,
}

/// Static description of one resource, used to answer Discover without asking the
/// object and to enforce [`Access`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ResourceDef {
    /// Resource ID within its object.
    pub id: u16,
    /// Permitted operations.
    pub access: Access,
    /// True if the resource has multiple instances.
    pub multiple: bool,
    /// Data type, used to decode incoming values.
    pub ty: DataType,
}

/// Two-component Object Version from Core §7.2.2.
///
/// Ordering compares the major component first, then the minor component; it is numeric,
/// not a decimal or lexical comparison (`1.10` is newer than `1.2`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct ObjectVersion {
    /// Breaking-evolution component.
    pub major: u8,
    /// Backwards-compatible-evolution component.
    pub minor: u8,
}

impl Default for ObjectVersion {
    fn default() -> Self {
        Self::V1_0
    }
}

impl ObjectVersion {
    /// The implicit version when no `ver` attribute is present.
    pub const V1_0: ObjectVersion = ObjectVersion::new(1, 0);

    /// Construct a version from its two numeric components.
    pub const fn new(major: u8, minor: u8) -> ObjectVersion {
        ObjectVersion { major, minor }
    }
}

/// An LwM2M object implemented by your application.
///
/// Implementors are stored as `&mut dyn Object` in a slice, which is the one place
/// this crate uses dynamic dispatch. The alternative — a generic tuple of object
/// types — makes the registry type unnameable and the compile errors unreadable, for
/// a saving of two words per object. Wakaama makes the same trade with function
/// pointer tables. See ARCHITECTURE.md §4.3.
pub trait Object {
    /// Object ID, e.g. 3 for Device.
    fn id(&self) -> u16;

    /// Object specification version as `(major, minor)`.
    ///
    /// Version 1.0 is the implicit default and is omitted from registration links.
    /// Returning a different version makes Register and object-list Updates attach the
    /// `ver` attribute to the Object link.
    fn version(&self) -> ObjectVersion {
        ObjectVersion::V1_0
    }

    /// Instance IDs currently present, ascending. Most objects return a
    /// single-element slice; `&[0]` is the usual answer.
    fn instances(&self) -> &[u16];

    /// Number of currently present instances.
    ///
    /// The default uses [`Object::instances`]. Objects backed by shared protocol state
    /// may override this together with [`Object::instance_at`] to expose a live view
    /// without allocating a temporary slice.
    fn instance_count(&self) -> usize {
        self.instances().len()
    }

    /// Instance ID at `index`, in ascending order.
    fn instance_at(&self, index: usize) -> Option<u16> {
        self.instances().get(index).copied()
    }

    /// Static resource descriptions for this object, ascending by ID.
    fn resources(&self) -> &[ResourceDef];

    /// Read one resource or resource instance.
    ///
    /// `path` is guaranteed by the caller to be at least resource-depth and to name
    /// this object. Return [`Error::NotFound`] for an instance or resource you do
    /// not have.
    fn read(&self, path: Path) -> Result<ResourceValue<'_>, Error>;

    /// Write one resource or resource instance.
    ///
    /// The default rejects everything, so read-only objects need not implement it.
    fn write(&mut self, path: Path, value: ResourceValue<'_>) -> Result<(), Error> {
        let _ = (path, value);
        Err(Error::NotAllowed)
    }

    /// Validate an application-specific write constraint without changing state.
    ///
    /// The endpoint already validates path existence, access flags, and wire type before
    /// calling this hook. Implement it for range checks or cross-resource invariants.
    /// Write-Composite calls this for every record before applying any record, which is
    /// its allocation-free transaction boundary. Once this method returns `Ok(())`,
    /// [`Object::write`] **must** accept the same value while the object is unchanged.
    fn validate_write(&self, path: Path, value: ResourceValue<'_>) -> Result<(), Error> {
        let _ = (path, value);
        Ok(())
    }

    /// Validate object-local invariants before accepting Bootstrap-Finish.
    ///
    /// Dynamic provisioning objects override this to reject missing mandatory resources
    /// and invalid staged values. Cross-object account pairing is checked by the endpoint.
    fn validate_bootstrap(&self) -> Result<(), Error> {
        Ok(())
    }

    /// Serialize rollback state before an atomic Bootstrap-Pack replacement.
    ///
    /// Mutable bootstrap objects override this together with
    /// [`Object::restore_bootstrap_snapshot`]. The buffer is supplied by the caller; the
    /// default refuses participation so an object can never be mutated without rollback.
    fn bootstrap_snapshot(&self, out: &mut [u8]) -> Result<usize, Error> {
        let _ = out;
        Err(Error::NotAllowed)
    }

    /// Restore bytes previously produced by [`Object::bootstrap_snapshot`].
    fn restore_bootstrap_snapshot(&mut self, snapshot: &[u8]) -> Result<(), Error> {
        let _ = snapshot;
        Err(Error::NotAllowed)
    }

    /// Reset writable resources of `instance` before a replace Write.
    ///
    /// A PUT at Object Instance depth replaces the representation: writable resources
    /// absent from the payload revert to their object-defined defaults. The endpoint calls
    /// this only after validating the complete payload, then applies every supplied value
    /// through [`Object::write`]. Read-only implementations may keep the default refusal.
    fn reset(&mut self, instance: u16) -> Result<(), Error> {
        let _ = instance;
        Err(Error::NotAllowed)
    }

    /// Execute a resource, with the raw LwM2M execute arguments (Core 1.2.2 §C.2).
    ///
    /// The default rejects everything.
    fn execute(&mut self, path: Path, args: &[u8]) -> Result<(), Error> {
        let _ = (path, args);
        Err(Error::NotAllowed)
    }

    /// Instance IDs of a multiple-instance resource, ascending.
    ///
    /// Answers the `dim` attribute in Discover responses. The default returns an empty
    /// slice, which is correct for objects with no multiple-instance resources.
    fn resource_instances(&self, path: Path) -> &[u16] {
        let _ = path;
        &[]
    }

    /// Number of Resource Instances present in a multiple Resource.
    fn resource_instance_count(&self, path: Path) -> usize {
        self.resource_instances(path).len()
    }

    /// Resource Instance ID at `index`, in ascending order.
    fn resource_instance_at(&self, path: Path, index: usize) -> Option<u16> {
        self.resource_instances(path).get(index).copied()
    }

    /// Create an object instance (Core §6.3.6, 13 mandatory requirements).
    ///
    /// `requested` is the server-assigned instance ID, or `None` when the server leaves
    /// the choice to the client — in which case the implementation picks one and returns
    /// it. The **object owns its instance storage**: this crate never allocates, so an
    /// implementation with a full fixed-size array returns [`Error::CapacityExceeded`],
    /// which the request layer maps to 5.00 rather than to a 4.xx client error.
    ///
    /// The default rejects everything, so single-instance objects need not implement it.
    fn create(&mut self, requested: Option<u16>) -> Result<u16, Error> {
        let _ = requested;
        Err(Error::NotAllowed)
    }

    /// Delete an object instance (Core §6.3.7).
    ///
    /// The default rejects everything. Callers are responsible for discarding the
    /// instance's ACL entries afterwards — see [`crate::access::AclTable::forget`] — so a
    /// recreated instance cannot inherit the deleted one's rights.
    fn delete(&mut self, instance: u16) -> Result<(), Error> {
        let _ = instance;
        Err(Error::NotAllowed)
    }
}

/// Iterate the live Object Instance IDs exposed by a trait object.
pub(crate) fn instance_ids(object: &dyn Object) -> impl Iterator<Item = u16> + '_ {
    (0..object.instance_count()).filter_map(|index| object.instance_at(index))
}

/// Iterate the live Resource Instance IDs exposed by a trait object.
pub(crate) fn resource_instance_ids(
    object: &dyn Object,
    path: Path,
) -> impl Iterator<Item = u16> + '_ {
    (0..object.resource_instance_count(path))
        .filter_map(move |index| object.resource_instance_at(path, index))
}

/// The operation a server is attempting.
///
/// Also the input to [`crate::access::Rights::required_for`], which maps each operation to
/// the ACL bit that governs it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Operation {
    /// Read, Read-Composite, or Observe.
    Read,
    /// Write or Write-Composite.
    Write,
    /// Execute.
    Execute,
    /// Discover.
    Discover,
    /// Write-Attributes.
    WriteAttributes,
    /// Create an object instance.
    Create,
    /// Delete an object instance.
    Delete,
}

/// Validate a request against the data model, before any authorisation check.
///
/// Answers three questions in one place, so the rules exist once and are testable without
/// a transport: does the path name something that exists, is the operation legal at that
/// depth, and do the resource's access flags permit it.
///
/// Returns the resource definition for resource-depth paths, and `None` for object- and
/// instance-depth paths, which have no single definition.
///
/// The depth rules follow the operation definitions in Core §6.3:
///
/// | Depth | Path | Legal operations |
/// |---|---|---|
/// | 1 | `/3` | Create, Discover, Read, Write-Attributes |
/// | 2 | `/3/0` | Read, Write, Discover, Delete, Write-Attributes |
/// | 3 | `/3/0/1` | Read, Write, Execute, Discover, Write-Attributes |
/// | 4 | `/3/0/6/0` | Read, Write, Write-Attributes |
///
/// This is *not* the authorisation check. Authorisation is
/// [`crate::access::AccessControl`], applied separately, because the two failures are
/// distinguishable to a server: an unknown path is 4.04, a forbidden one is 4.01.
pub fn check_access(
    object: &dyn Object,
    path: Path,
    op: Operation,
) -> Result<Option<ResourceDef>, Error> {
    match path.object() {
        Some(id) if id == object.id() => {}
        // Root, or a path naming a different object: not this object's business.
        _ => return Err(Error::Malformed),
    }

    let legal_at_depth = matches!(
        (path.depth(), op),
        (
            1,
            Operation::Create | Operation::Discover | Operation::Read | Operation::WriteAttributes
        ) | (
            2,
            Operation::Read
                | Operation::Write
                | Operation::Discover
                | Operation::Delete
                | Operation::WriteAttributes
        ) | (
            3,
            Operation::Read
                | Operation::Write
                | Operation::Execute
                | Operation::Discover
                | Operation::WriteAttributes
        ) | (
            4,
            Operation::Read | Operation::Write | Operation::WriteAttributes
        )
    );
    if !legal_at_depth {
        return Err(Error::NotAllowed);
    }

    // Create targets the object, so there is no instance to look up yet.
    if let Some(instance) = path.instance() {
        if !(0..object.instance_count()).any(|index| object.instance_at(index) == Some(instance)) {
            return Err(Error::NotFound);
        }
    }

    let Some(resource_id) = path.resource() else {
        return Ok(None);
    };

    let def = object
        .resources()
        .iter()
        .copied()
        .find(|r| r.id == resource_id)
        .ok_or(Error::NotFound)?;

    if path.resource_instance().is_some() && !def.multiple {
        return Err(Error::Malformed);
    }

    let permitted = match op {
        Operation::Read | Operation::Discover | Operation::WriteAttributes => def.access.read,
        Operation::Write => def.access.write,
        Operation::Execute => def.access.execute,
        // Excluded at resource depth by the table above.
        Operation::Create | Operation::Delete => false,
    };
    if permitted {
        Ok(Some(def))
    } else {
        Err(Error::NotAllowed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Multi-instance stand-in for a writable object, exercising Create and Delete with
    /// the fixed-capacity storage a real `no_std` implementation would use.
    struct MultiObject {
        instances: [u16; 3],
        len: usize,
    }

    impl MultiObject {
        fn new() -> Self {
            MultiObject {
                instances: [0; 3],
                len: 1,
            }
        }
    }

    impl Object for MultiObject {
        fn id(&self) -> u16 {
            9
        }
        fn instances(&self) -> &[u16] {
            &self.instances[..self.len]
        }
        fn resources(&self) -> &[ResourceDef] {
            &[ResourceDef {
                id: 0,
                access: Access::RW,
                multiple: false,
                ty: DataType::Integer,
            }]
        }
        fn read(&self, _path: Path) -> Result<ResourceValue<'_>, Error> {
            Ok(ResourceValue::Int(0))
        }
        fn create(&mut self, requested: Option<u16>) -> Result<u16, Error> {
            if self.len == self.instances.len() {
                return Err(Error::CapacityExceeded);
            }
            let id = match requested {
                Some(id) => {
                    if self.instances[..self.len].contains(&id) {
                        // 4.09 Conflict territory: the instance already exists.
                        return Err(Error::NotAllowed);
                    }
                    id
                }
                // Client-assigned: lowest unused ID, which keeps Discover output tidy.
                None => (0u16..)
                    .find(|c| !self.instances[..self.len].contains(c))
                    .unwrap(),
            };
            self.instances[self.len] = id;
            self.len += 1;
            Ok(id)
        }
        fn delete(&mut self, instance: u16) -> Result<(), Error> {
            let pos = self.instances[..self.len]
                .iter()
                .position(|&i| i == instance)
                .ok_or(Error::NotFound)?;
            for i in pos..self.len - 1 {
                self.instances[i] = self.instances[i + 1];
            }
            self.len -= 1;
            Ok(())
        }
    }

    /// Minimal stand-in for the Device object (`/3`): one readable string, one
    /// executable reboot, one multiple-instance resource.
    struct TestObject;

    impl Object for TestObject {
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
                    ty: DataType::None,
                },
                ResourceDef {
                    id: 6,
                    access: Access::R,
                    multiple: true,
                    ty: DataType::Integer,
                },
                ResourceDef {
                    id: 13,
                    access: Access::RW,
                    multiple: false,
                    ty: DataType::Time,
                },
            ]
        }
        fn read(&self, path: Path) -> Result<ResourceValue<'_>, Error> {
            match path.resource() {
                Some(0) => Ok(ResourceValue::Str("fabio-labs")),
                Some(6) => Ok(ResourceValue::Int(1)),
                Some(13) => Ok(ResourceValue::Time(1_700_000_000)),
                _ => Err(Error::NotFound),
            }
        }
    }

    fn p(s: &str) -> Path {
        Path::parse(s).unwrap()
    }

    #[test]
    fn read_returns_borrowed_value() {
        let obj = TestObject;
        assert_eq!(
            obj.read(p("/3/0/0")).unwrap(),
            ResourceValue::Str("fabio-labs")
        );
        assert_eq!(obj.read(p("/3/0/99")), Err(Error::NotFound));
    }

    #[test]
    fn object_versions_compare_major_then_minor_numerically() {
        assert!(ObjectVersion::new(1, 10) > ObjectVersion::new(1, 2));
        assert!(ObjectVersion::new(2, 0) > ObjectVersion::new(1, u8::MAX));
        assert_eq!(ObjectVersion::default(), ObjectVersion::new(1, 0));
        assert_eq!(ObjectVersion::V1_0, ObjectVersion::new(1, 0));
    }

    #[test]
    fn access_rules_are_enforced_before_dispatch() {
        let obj = TestObject;

        assert!(check_access(&obj, p("/3/0/0"), Operation::Read).is_ok());
        // Read-only resource, so Write is refused without consulting the object.
        assert_eq!(
            check_access(&obj, p("/3/0/0"), Operation::Write),
            Err(Error::NotAllowed)
        );
        // Execute-only resource is not readable.
        assert_eq!(
            check_access(&obj, p("/3/0/4"), Operation::Read),
            Err(Error::NotAllowed)
        );
        assert!(check_access(&obj, p("/3/0/4"), Operation::Execute).is_ok());
        assert!(check_access(&obj, p("/3/0/13"), Operation::Write).is_ok());
    }

    #[test]
    fn unknown_instances_and_resources_are_not_found() {
        let obj = TestObject;
        assert_eq!(
            check_access(&obj, p("/3/1/0"), Operation::Read),
            Err(Error::NotFound),
            "instance 1 does not exist"
        );
        assert_eq!(
            check_access(&obj, p("/3/0/7"), Operation::Read),
            Err(Error::NotFound)
        );
    }

    #[test]
    fn resource_instance_only_allowed_on_multiple_resources() {
        let obj = TestObject;
        assert!(check_access(&obj, p("/3/0/6/0"), Operation::Read).is_ok());
        assert_eq!(
            check_access(&obj, p("/3/0/0/0"), Operation::Read),
            Err(Error::Malformed),
            "resource 0 is single-instance"
        );
    }

    #[test]
    fn object_and_instance_depth_paths_are_valid_now() {
        let obj = TestObject;
        // Object-depth Read and Discover are legal (read the whole object).
        assert_eq!(check_access(&obj, p("/3"), Operation::Read), Ok(None));
        assert_eq!(check_access(&obj, p("/3"), Operation::Discover), Ok(None));
        // Instance-depth likewise.
        assert_eq!(check_access(&obj, p("/3/0"), Operation::Read), Ok(None));
        assert_eq!(check_access(&obj, p("/3/0"), Operation::Write), Ok(None));
    }

    #[test]
    fn operations_are_restricted_by_depth() {
        let obj = TestObject;
        // Create only at object depth.
        assert_eq!(check_access(&obj, p("/3"), Operation::Create), Ok(None));
        assert_eq!(
            check_access(&obj, p("/3/0"), Operation::Create),
            Err(Error::NotAllowed)
        );
        // Delete only at instance depth.
        assert_eq!(check_access(&obj, p("/3/0"), Operation::Delete), Ok(None));
        assert_eq!(
            check_access(&obj, p("/3"), Operation::Delete),
            Err(Error::NotAllowed)
        );
        assert_eq!(
            check_access(&obj, p("/3/0/13"), Operation::Delete),
            Err(Error::NotAllowed)
        );
        // Execute only at resource depth.
        assert_eq!(
            check_access(&obj, p("/3/0"), Operation::Execute),
            Err(Error::NotAllowed)
        );
        // Resource-instance depth is read/write only.
        assert_eq!(
            check_access(&obj, p("/3/0/6/0"), Operation::Discover),
            Err(Error::NotAllowed)
        );
    }

    #[test]
    fn discover_and_write_attributes_follow_the_read_flag() {
        let obj = TestObject;
        assert!(check_access(&obj, p("/3/0/0"), Operation::Discover).is_ok());
        assert!(check_access(&obj, p("/3/0/0"), Operation::WriteAttributes).is_ok());
        // Execute-only resource has no read flag, so neither is permitted.
        assert_eq!(
            check_access(&obj, p("/3/0/4"), Operation::Discover),
            Err(Error::NotAllowed)
        );
    }

    #[test]
    fn paths_naming_another_object_are_rejected() {
        let obj = TestObject; // id 3
        assert_eq!(
            check_access(&obj, p("/4/0/0"), Operation::Read),
            Err(Error::Malformed)
        );
        assert_eq!(
            check_access(&obj, p("/"), Operation::Read),
            Err(Error::Malformed)
        );
    }

    #[test]
    fn check_access_returns_the_resource_definition() {
        let obj = TestObject;
        let def = check_access(&obj, p("/3/0/6"), Operation::Read)
            .unwrap()
            .unwrap();
        assert_eq!(def.id, 6);
        assert!(def.multiple);
    }

    #[test]
    fn default_write_and_execute_refuse() {
        let mut obj = TestObject;
        assert_eq!(
            obj.write(p("/3/0/13"), ResourceValue::Int(1)),
            Err(Error::NotAllowed),
            "default impl refuses; TestObject does not override it"
        );
        assert_eq!(obj.execute(p("/3/0/4"), &[]), Err(Error::NotAllowed));
    }

    #[test]
    fn default_create_and_delete_refuse() {
        let mut obj = TestObject;
        assert_eq!(obj.create(None), Err(Error::NotAllowed));
        assert_eq!(obj.delete(0), Err(Error::NotAllowed));
        assert!(obj.resource_instances(p("/3/0/6")).is_empty());
    }

    #[test]
    fn create_with_server_assigned_id() {
        let mut obj = MultiObject::new();
        assert_eq!(obj.instances(), &[0]);
        assert_eq!(obj.create(Some(5)).unwrap(), 5);
        assert_eq!(obj.instances(), &[0, 5]);
        // Re-creating an existing instance is refused rather than silently replacing it.
        assert_eq!(obj.create(Some(5)), Err(Error::NotAllowed));
    }

    #[test]
    fn create_with_client_assigned_id_picks_lowest_free() {
        let mut obj = MultiObject::new(); // instance 0 exists
        assert_eq!(obj.create(None).unwrap(), 1);
        assert_eq!(obj.create(None).unwrap(), 2);
        assert_eq!(obj.instances(), &[0, 1, 2]);
    }

    #[test]
    fn create_reports_capacity_rather_than_overflowing() {
        let mut obj = MultiObject::new();
        obj.create(None).unwrap();
        obj.create(None).unwrap();
        assert_eq!(obj.instances().len(), 3, "fixed storage is full");
        assert_eq!(
            obj.create(None),
            Err(Error::CapacityExceeded),
            "a full object is a 5.00, not a client error"
        );
    }

    #[test]
    fn delete_removes_and_compacts() {
        let mut obj = MultiObject::new();
        obj.create(Some(7)).unwrap();
        obj.create(Some(9)).unwrap();
        assert_eq!(obj.instances(), &[0, 7, 9]);

        obj.delete(7).unwrap();
        assert_eq!(obj.instances(), &[0, 9], "remaining instances stay ordered");

        assert_eq!(obj.delete(7), Err(Error::NotFound), "already gone");

        // The slot freed by Delete is reusable, so Create/Delete cycles do not leak.
        assert_eq!(obj.create(None).unwrap(), 1);
    }

    #[test]
    fn created_instances_become_addressable() {
        let mut obj = MultiObject::new();
        assert_eq!(
            check_access(&obj, p("/9/4/0"), Operation::Read),
            Err(Error::NotFound),
            "instance 4 does not exist yet"
        );
        obj.create(Some(4)).unwrap();
        assert!(
            check_access(&obj, p("/9/4/0"), Operation::Read).is_ok(),
            "Create must make the instance reachable"
        );
        obj.delete(4).unwrap();
        assert_eq!(
            check_access(&obj, p("/9/4/0"), Operation::Read),
            Err(Error::NotFound),
            "Delete must make it unreachable again"
        );
    }
}
