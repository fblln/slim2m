//! LwM2M resource paths: `/`, `/3`, `/3/0`, `/3/0/1`, `/3/0/6/0`.
//!
//! A path is at most four 16-bit IDs deep (object, instance, resource,
//! resource-instance). Fixed-size and `Copy`, so it costs 10 bytes and never
//! allocates.

use crate::Error;

/// The maximum depth of an LwM2M path.
pub const MAX_DEPTH: usize = 4;

/// ID 65535 is reserved by the specification and never a valid object,
/// instance or resource ID.
pub const RESERVED_ID: u16 = 65535;

/// A hierarchical LwM2M path.
///
/// ```
/// use slim2m_core::Path;
/// let p = Path::parse("/3/0/1").unwrap();
/// assert_eq!(p.depth(), 3);
/// assert_eq!(p.object(), Some(3));
/// assert_eq!(p.resource(), Some(1));
/// assert!(Path::parse("/3").unwrap().contains(&p));
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Path {
    ids: [u16; MAX_DEPTH],
    depth: u8,
}

impl Path {
    /// The root path, `/`. Used by Bootstrap Delete and Discover.
    pub const ROOT: Path = Path {
        ids: [0; MAX_DEPTH],
        depth: 0,
    };

    /// Build a path from a slice of IDs, shallowest first.
    ///
    /// Returns [`Error::Malformed`] if there are more than [`MAX_DEPTH`] IDs or if
    /// any ID is [`RESERVED_ID`].
    pub fn from_ids(ids: &[u16]) -> Result<Path, Error> {
        if ids.len() > MAX_DEPTH {
            return Err(Error::Malformed);
        }
        let mut out = Path::ROOT;
        for (slot, &id) in out.ids.iter_mut().zip(ids) {
            if id == RESERVED_ID {
                return Err(Error::Malformed);
            }
            *slot = id;
        }
        out.depth = ids.len() as u8;
        Ok(out)
    }

    /// Parse a path in its textual form, with or without a leading slash.
    ///
    /// Accepts `/`, `/3`, `3`, `/3/0/1/2`. Rejects empty segments (`//3`), trailing
    /// slashes (`/3/`), non-digits, values above 65534, and depths above
    /// [`MAX_DEPTH`].
    pub fn parse(s: &str) -> Result<Path, Error> {
        let body = s.strip_prefix('/').unwrap_or(s);
        if body.is_empty() {
            return Ok(Path::ROOT);
        }
        let mut ids = [0u16; MAX_DEPTH];
        let mut depth = 0usize;
        for segment in body.split('/') {
            if depth == MAX_DEPTH {
                return Err(Error::Malformed);
            }
            // Explicit digit check before `parse`, because `u16::from_str` accepts a
            // leading `+` — `"+3".parse::<u16>()` is `Ok(3)`. On a wire format that
            // would make `/+3` and `/3` the same path, so reject anything that is not
            // pure ASCII digits. This also covers empty segments (`//3`, trailing
            // slash) and whitespace without separate cases.
            if segment.is_empty() || !segment.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Error::Malformed);
            }
            let id: u16 = segment.parse().map_err(|_| Error::Malformed)?;
            if id == RESERVED_ID {
                return Err(Error::Malformed);
            }
            ids[depth] = id;
            depth += 1;
        }
        Ok(Path {
            ids,
            depth: depth as u8,
        })
    }

    /// Number of IDs present: 0 for root, 3 for `/3/0/1`.
    pub fn depth(&self) -> usize {
        self.depth as usize
    }

    /// The IDs present, shallowest first.
    pub fn ids(&self) -> &[u16] {
        &self.ids[..self.depth as usize]
    }

    /// Object ID, if the path is at least one level deep.
    pub fn object(&self) -> Option<u16> {
        self.at(0)
    }

    /// Object instance ID, if present.
    pub fn instance(&self) -> Option<u16> {
        self.at(1)
    }

    /// Resource ID, if present.
    pub fn resource(&self) -> Option<u16> {
        self.at(2)
    }

    /// Resource instance ID, if present (multiple-instance resources only).
    pub fn resource_instance(&self) -> Option<u16> {
        self.at(3)
    }

    fn at(&self, level: usize) -> Option<u16> {
        if level < self.depth as usize {
            Some(self.ids[level])
        } else {
            None
        }
    }

    /// True if `self` is a prefix of `other`, i.e. `other` is inside `self`.
    ///
    /// Root contains everything, and a path contains itself. This is the predicate
    /// that decides whether a write or a notification affects a given observation.
    pub fn contains(&self, other: &Path) -> bool {
        self.depth <= other.depth && self.ids() == &other.ids()[..self.depth as usize]
    }

    /// Append one ID, returning the deeper path.
    pub fn child(&self, id: u16) -> Result<Path, Error> {
        if self.depth as usize == MAX_DEPTH {
            return Err(Error::CapacityExceeded);
        }
        if id == RESERVED_ID {
            return Err(Error::Malformed);
        }
        let mut out = *self;
        out.ids[self.depth as usize] = id;
        out.depth += 1;
        Ok(out)
    }

    /// Drop the deepest ID. Root's parent is root.
    pub fn parent(&self) -> Path {
        let mut out = *self;
        out.depth = self.depth.saturating_sub(1);
        // Unused slots must stay zero: `PartialEq` is derived over the whole array, so a
        // stale ID left behind here would make `/3/0/1`.parent() != `/3/0`.
        out.ids[out.depth as usize] = 0;
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_depths() {
        assert_eq!(Path::parse("/").unwrap(), Path::ROOT);
        assert_eq!(Path::parse("").unwrap(), Path::ROOT);
        assert_eq!(Path::parse("/3").unwrap().ids(), &[3]);
        assert_eq!(Path::parse("3").unwrap().ids(), &[3]);
        assert_eq!(Path::parse("/3/0").unwrap().ids(), &[3, 0]);
        assert_eq!(Path::parse("/3/0/1").unwrap().ids(), &[3, 0, 1]);
        assert_eq!(Path::parse("/3/0/6/0").unwrap().ids(), &[3, 0, 6, 0]);
        assert_eq!(Path::parse("/65534").unwrap().ids(), &[65534]);
    }

    #[test]
    fn rejects_malformed() {
        for bad in [
            "/3/",        // trailing slash
            "//3",        // empty segment
            "/3//0",      // empty middle segment
            "/3/0/1/2/3", // too deep
            "/-1",        // negative
            "/65536",     // overflow
            "/65535",     // reserved
            "/3/65535",   // reserved at depth
            "/a",         // not a digit
            "/3 ",        // trailing whitespace
            " /3",        // leading whitespace
            "/+3",        // leading plus — `u16::from_str` would accept this
            "/٣",         // Arabic-Indic digit three: not ASCII
        ] {
            assert_eq!(Path::parse(bad), Err(Error::Malformed), "accepted {bad:?}");
        }
    }

    #[test]
    fn containment_is_prefix() {
        let root = Path::ROOT;
        let obj = Path::parse("/3").unwrap();
        let inst = Path::parse("/3/0").unwrap();
        let res = Path::parse("/3/0/1").unwrap();
        let other = Path::parse("/4/0").unwrap();

        assert!(root.contains(&res));
        assert!(obj.contains(&res));
        assert!(inst.contains(&res));
        assert!(res.contains(&res), "a path contains itself");
        assert!(!res.contains(&inst), "deeper does not contain shallower");
        assert!(!obj.contains(&other));
    }

    #[test]
    fn child_and_parent_round_trip() {
        let inst = Path::parse("/3/0").unwrap();
        let res = inst.child(1).unwrap();
        assert_eq!(res.ids(), &[3, 0, 1]);
        assert_eq!(res.parent(), inst);
        assert_eq!(Path::ROOT.parent(), Path::ROOT);

        let deepest = Path::parse("/3/0/6/0").unwrap();
        assert_eq!(deepest.child(1), Err(Error::CapacityExceeded));
        assert_eq!(inst.child(RESERVED_ID), Err(Error::Malformed));
    }

    #[test]
    fn from_ids_matches_parse() {
        assert_eq!(
            Path::from_ids(&[3, 0, 1]).unwrap(),
            Path::parse("/3/0/1").unwrap()
        );
        assert_eq!(Path::from_ids(&[]).unwrap(), Path::ROOT);
        assert_eq!(Path::from_ids(&[1, 2, 3, 4, 5]), Err(Error::Malformed));
    }
}
