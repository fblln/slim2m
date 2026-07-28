//! `<NOTIFICATION>` class attributes (Core 1.2.2 §7.3.2).
//!
//! These parameterise the Notify operation: how often to report, and on what change.
//! Set by Write-Attributes, or passed inline with Observe in 1.2.
//!
//! Conformance note: §7.3.2 says *"The LwM2M Server MUST support and LwM2M Client SHOULD
//! support all the `<NOTIFICATION>` Class Attributes"* — so for a client these are SHOULD,
//! not MUST. They are nonetheless required in practice, because a server that sets `pmax`
//! and receives nothing has no way to distinguish a conformant client from a broken one.
//!
//! Attributes are **per-server**: §6.3.2 requires a Discover response to return only the
//! attributes belonging to the server that asked. Storage that ignores this will leak one
//! server's reporting configuration to another, so [`AttrTable`] is keyed by
//! `(ServerId, Path)`.

use crate::{access::ServerId, link::Writer, Error, Path};

/// Widest decimal text we keep for a numeric attribute.
///
/// Numeric attributes are stored *both* as `f64` (for comparison) and as the text the
/// server sent (for re-emission in Discover). That avoids formatting floats — which on an
/// AVR-class target means linking software floating point plus `core::fmt` — and it
/// round-trips `42.2` exactly as written instead of risking `42.200000000000003`.
const NUM_TEXT: usize = 24;

/// A numeric attribute value: `gt`, `lt`, `st`.
#[derive(Clone, Copy, Debug)]
pub struct Num {
    value: f64,
    text: [u8; NUM_TEXT],
    len: u8,
}

impl Num {
    /// Parse from the text a server sent, keeping both the value and the spelling.
    pub fn parse(s: &str) -> Result<Num, Error> {
        if s.is_empty() || s.len() > NUM_TEXT {
            return Err(Error::Malformed);
        }
        // The CoRE Link grammar for these is `1*DIGIT ["." 1*DIGIT]`, optionally signed.
        // `f64::from_str` would also accept `inf`, `NaN` and exponent forms, none of which
        // belong in a notification threshold.
        let body = s.strip_prefix('-').unwrap_or(s);
        let mut parts = body.split('.');
        let int = parts.next().unwrap_or("");
        let frac = parts.next();
        if parts.next().is_some() || int.is_empty() || !int.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::Malformed);
        }
        if let Some(frac) = frac {
            if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Error::Malformed);
            }
        }
        let value: f64 = s.parse().map_err(|_| Error::Malformed)?;
        let mut text = [0u8; NUM_TEXT];
        text[..s.len()].copy_from_slice(s.as_bytes());
        Ok(Num {
            value,
            text,
            len: s.len() as u8,
        })
    }

    /// The numeric value, for evaluating notification conditions.
    pub fn value(&self) -> f64 {
        self.value
    }

    /// The original spelling, for Discover output.
    pub fn text(&self) -> &str {
        core::str::from_utf8(&self.text[..self.len as usize]).unwrap_or("0")
    }
}

impl PartialEq for Num {
    /// Compares values, not spellings: `50` and `50.0` are the same threshold.
    fn eq(&self, other: &Self) -> bool {
        self.value == other.value
    }
}

/// The notification attributes attached at one level.
///
/// Every field is optional because "unset" is meaningful: it means "inherit from the level
/// above, or fall back to the Server Account default".
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Attributes {
    /// `pmin` — minimum seconds between notifications. Default 0.
    pub pmin: Option<u32>,
    /// `pmax` — maximum seconds between notifications. 0 means "ignore pmax".
    pub pmax: Option<u32>,
    /// `gt` — notify when the value rises above this.
    pub gt: Option<Num>,
    /// `lt` — notify when the value falls below this.
    pub lt: Option<Num>,
    /// `st` — minimum change since the last notification.
    pub st: Option<Num>,
    /// `epmin` — minimum evaluation period (1.1).
    pub epmin: Option<u32>,
    /// `epmax` — maximum evaluation period (1.1).
    pub epmax: Option<u32>,
    /// `con` — confirmable notification (1.2). Encoded as an integer.
    pub con: Option<u32>,
    /// `hqmax` — maximum historical queue (1.2).
    ///
    /// Note: §7.3.2 records that this attribute is specified by LwM2M but *not* referenced
    /// by the conditional-attributes RFC it otherwise defers to, so server behaviour
    /// varies. Verify against your server before relying on it.
    pub hqmax: Option<u32>,
    /// `edge` — notify on edge transitions (1.2). Encoded as an integer.
    pub edge: Option<u32>,
}

impl Attributes {
    /// Set or clear one attribute by its CoRE Link parameter name.
    ///
    /// `value: None` clears it, which is how Write-Attributes removes an attribute — the
    /// parameter name appears in the query with no `=value`.
    ///
    /// Does **not** validate cross-attribute consistency; call [`Attributes::validate`]
    /// once the whole set has been applied, since a server may legitimately send `lt` and
    /// `gt` in one request in either order.
    pub fn set(&mut self, name: &str, value: Option<&str>) -> Result<(), Error> {
        match name {
            "pmin" => self.pmin = parse_u32(value)?,
            "pmax" => self.pmax = parse_u32(value)?,
            "epmin" => self.epmin = parse_u32(value)?,
            "epmax" => self.epmax = parse_u32(value)?,
            "con" => self.con = parse_u32(value)?,
            "hqmax" => self.hqmax = parse_u32(value)?,
            "edge" => self.edge = parse_u32(value)?,
            "gt" => self.gt = parse_num(value)?,
            "lt" => self.lt = parse_num(value)?,
            "st" => self.st = parse_num(value)?,
            _ => return Err(Error::NotFound),
        }
        Ok(())
    }

    /// Apply a Write-Attributes query string: `pmin=10&pmax=60&lt=42.2&gt`.
    ///
    /// A leading `?` is tolerated. Unknown parameters are an error rather than ignored, so
    /// a typo produces 4.00 instead of silently doing nothing.
    pub fn apply_query(&mut self, query: &str) -> Result<(), Error> {
        let query = query.strip_prefix('?').unwrap_or(query);
        if query.is_empty() {
            return Ok(());
        }
        for pair in query.split('&') {
            if pair.is_empty() {
                return Err(Error::Malformed);
            }
            match pair.split_once('=') {
                Some((name, value)) => self.set(name, Some(value))?,
                None => self.set(pair, None)?,
            }
        }
        Ok(())
    }

    /// Check the cross-attribute rules §7.3.2 makes normative.
    ///
    /// Two of them are hard rejections:
    ///
    /// - `lt < gt`
    /// - `lt + 2·st < gt`
    ///
    /// *"the operation MUST be rejected if the conditions above are violated"* — so a
    /// Write-Attributes or Observe carrying an inconsistent set answers 4.00 rather than
    /// storing it.
    ///
    /// And one more: if both are present, `epmin < epmax`.
    ///
    /// `pmax < pmin` is deliberately **not** an error here — see
    /// [`Attributes::effective_pmax`].
    pub fn validate(&self) -> Result<(), Error> {
        if let (Some(lt), Some(gt)) = (self.lt, self.gt) {
            // `partial_cmp` rather than `!(a < b)`: NaN is incomparable and must be rejected.
            if lt.value().partial_cmp(&gt.value()) != Some(core::cmp::Ordering::Less) {
                return Err(Error::Malformed);
            }
            if let Some(st) = self.st {
                let lo = lt.value() + 2.0 * st.value();
                if lo.partial_cmp(&gt.value()) != Some(core::cmp::Ordering::Less) {
                    return Err(Error::Malformed);
                }
            }
        }
        if let (Some(epmin), Some(epmax)) = (self.epmin, self.epmax) {
            if epmin >= epmax {
                return Err(Error::Malformed);
            }
        }
        if self.con.is_some_and(|value| value > 1) || self.edge.is_some_and(|value| value > 1) {
            return Err(Error::Malformed);
        }
        Ok(())
    }

    /// The `pmax` actually in force.
    ///
    /// `None` when there is no maximum period, which happens in two distinct cases the
    /// spec treats identically: `pmax` is 0 ("MUST be ignored"), or `pmax < pmin` ("pmax
    /// will be ignored for the Resource to which such inconsistent timing conditions are
    /// applied"). Note that the second is an *ignore*, not a rejection — which is why
    /// [`Attributes::validate`] lets it through.
    pub fn effective_pmax(&self) -> Option<u32> {
        let pmax = self.pmax?;
        if pmax == 0 {
            return None;
        }
        if pmax < self.pmin.unwrap_or(0) {
            return None;
        }
        Some(pmax)
    }

    /// Resolve inheritance: attributes attached to a level apply to that level and below,
    /// and a lower level's value prevails over an upper one's (§7.3.2).
    ///
    /// Pass the levels outermost-first — object, instance, resource, resource instance.
    pub fn resolve(levels: &[&Attributes]) -> Attributes {
        let mut out = Attributes::default();
        for level in levels {
            out.pmin = level.pmin.or(out.pmin);
            out.pmax = level.pmax.or(out.pmax);
            out.gt = level.gt.or(out.gt);
            out.lt = level.lt.or(out.lt);
            out.st = level.st.or(out.st);
            out.epmin = level.epmin.or(out.epmin);
            out.epmax = level.epmax.or(out.epmax);
            out.con = level.con.or(out.con);
            out.hqmax = level.hqmax.or(out.hqmax);
            out.edge = level.edge.or(out.edge);
        }
        out
    }

    /// Whether any attribute is set.
    pub fn is_empty(&self) -> bool {
        *self == Attributes::default()
    }

    /// Serialise as CoRE Link parameters: `;pmin=10;pmax=60;gt=50;lt=42.2`.
    ///
    /// Emitted in the order the spec's examples use, so Discover output is byte-comparable
    /// against them.
    pub fn write_params(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        if let Some(pmin) = self.pmin {
            w.push_str(";pmin=")?;
            w.push_u64(pmin as u64)?;
        }
        if let Some(pmax) = self.pmax {
            w.push_str(";pmax=")?;
            w.push_u64(pmax as u64)?;
        }
        if let Some(epmin) = self.epmin {
            w.push_str(";epmin=")?;
            w.push_u64(epmin as u64)?;
        }
        if let Some(epmax) = self.epmax {
            w.push_str(";epmax=")?;
            w.push_u64(epmax as u64)?;
        }
        if let Some(gt) = self.gt {
            w.push_str(";gt=")?;
            w.push_str(gt.text())?;
        }
        if let Some(lt) = self.lt {
            w.push_str(";lt=")?;
            w.push_str(lt.text())?;
        }
        if let Some(st) = self.st {
            w.push_str(";st=")?;
            w.push_str(st.text())?;
        }
        if let Some(con) = self.con {
            w.push_str(";con=")?;
            w.push_u64(con as u64)?;
        }
        if let Some(hqmax) = self.hqmax {
            w.push_str(";hqmax=")?;
            w.push_u64(hqmax as u64)?;
        }
        if let Some(edge) = self.edge {
            w.push_str(";edge=")?;
            w.push_u64(edge as u64)?;
        }
        Ok(())
    }
}

fn parse_u32(value: Option<&str>) -> Result<Option<u32>, Error> {
    match value {
        None => Ok(None),
        Some(s) => {
            if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Error::Malformed);
            }
            s.parse().map(Some).map_err(|_| Error::Malformed)
        }
    }
}

fn parse_num(value: Option<&str>) -> Result<Option<Num>, Error> {
    match value {
        None => Ok(None),
        Some(s) => Num::parse(s).map(Some),
    }
}

/// Per-server, per-path attribute storage — the state Write-Attributes mutates.
///
/// Fixed capacity, flat, and keyed by `(ServerId, Path)` so that two servers configuring
/// the same resource differently cannot see each other's settings.
#[derive(Clone, Debug)]
pub struct AttrTable<const N: usize> {
    entries: [Option<(ServerId, Path, Attributes)>; N],
}

impl<const N: usize> Default for AttrTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> AttrTable<N> {
    /// An empty table.
    pub const fn new() -> Self {
        AttrTable { entries: [None; N] }
    }

    /// Attributes attached at exactly `path` for `server`, if any.
    pub fn get(&self, server: ServerId, path: Path) -> Option<&Attributes> {
        self.entries
            .iter()
            .flatten()
            .find(|(s, p, _)| *s == server && *p == path)
            .map(|(_, _, a)| a)
    }

    /// Replace the attributes attached at `path` for `server`.
    ///
    /// Storing an empty set removes the entry, so clearing every attribute frees the slot
    /// instead of pinning it forever.
    pub fn set(&mut self, server: ServerId, path: Path, attrs: Attributes) -> Result<(), Error> {
        attrs.validate()?;
        let existing = self
            .entries
            .iter_mut()
            .find(|e| matches!(e, Some((s, p, _)) if *s == server && *p == path));

        if attrs.is_empty() {
            if let Some(slot) = existing {
                *slot = None;
            }
            return Ok(());
        }
        if let Some(slot) = existing {
            *slot = Some((server, path, attrs));
            return Ok(());
        }
        let slot = self
            .entries
            .iter_mut()
            .find(|e| e.is_none())
            .ok_or(Error::CapacityExceeded)?;
        *slot = Some((server, path, attrs));
        Ok(())
    }

    /// Attributes in force at `path` for `server`, resolving inheritance from every
    /// ancestor level.
    pub fn effective(&self, server: ServerId, path: Path) -> Attributes {
        let mut out = Attributes::default();
        // Outermost first, so deeper levels overwrite shallower ones.
        let mut level = Path::ROOT;
        for &id in path.ids() {
            level = match level.child(id) {
                Ok(next) => next,
                Err(_) => break,
            };
            if let Some(attrs) = self.get(server, level) {
                out = Attributes::resolve(&[&out, attrs]);
            }
        }
        out
    }

    /// Drop every entry belonging to `server` — on de-registration, or when the server is
    /// removed.
    pub fn forget_server(&mut self, server: ServerId) {
        for slot in self.entries.iter_mut() {
            if matches!(slot, Some((s, _, _)) if *s == server) {
                *slot = None;
            }
        }
    }

    /// Drop every entry at or below `path` — on Delete, so a recreated instance starts
    /// clean.
    pub fn forget_subtree(&mut self, path: Path) {
        for slot in self.entries.iter_mut() {
            if matches!(slot, Some((_, p, _)) if path.contains(p)) {
                *slot = None;
            }
        }
    }

    /// Number of entries stored.
    pub fn len(&self) -> usize {
        self.entries.iter().flatten().count()
    }

    /// Whether nothing is stored.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::link::Writer;

    fn sid(n: u16) -> ServerId {
        ServerId::new(n).unwrap()
    }

    fn p(s: &str) -> Path {
        Path::parse(s).unwrap()
    }

    /// Serialise into `scratch`, returning the byte count.
    fn params_str(a: &Attributes, scratch: &mut [u8; 96]) -> usize {
        let mut w = Writer::new(scratch);
        a.write_params(&mut w).unwrap();
        w.len()
    }

    #[test]
    fn numeric_values_keep_their_spelling() {
        let n = Num::parse("42.2").unwrap();
        assert_eq!(n.value(), 42.2);
        assert_eq!(n.text(), "42.2", "re-emitted exactly as received");

        let n = Num::parse("50").unwrap();
        assert_eq!(n.value(), 50.0);
        assert_eq!(n.text(), "50", "not 50.0");

        assert_eq!(Num::parse("-3.5").unwrap().value(), -3.5);
    }

    #[test]
    fn numeric_grammar_is_restricted() {
        for bad in [
            "", "abc", "1e5", "NaN", "inf", "1.", ".5", "1.2.3", "1 ", "+1", "0x10",
        ] {
            assert_eq!(Num::parse(bad), Err(Error::Malformed), "accepted {bad:?}");
        }
    }

    #[test]
    fn query_strings_set_and_clear() {
        let mut a = Attributes::default();
        a.apply_query("?pmin=10&pmax=60&lt=42.2&gt=50").unwrap();
        assert_eq!(a.pmin, Some(10));
        assert_eq!(a.pmax, Some(60));
        assert_eq!(a.gt.unwrap().value(), 50.0);

        // A bare name clears the attribute.
        a.apply_query("pmax").unwrap();
        assert_eq!(a.pmax, None);
        assert_eq!(a.pmin, Some(10), "other attributes untouched");
    }

    #[test]
    fn unknown_and_malformed_parameters_are_rejected() {
        let mut a = Attributes::default();
        assert_eq!(
            a.apply_query("pmim=10"),
            Err(Error::NotFound),
            "typo, not silence"
        );
        assert_eq!(a.apply_query("pmin=-1"), Err(Error::Malformed));
        assert_eq!(a.apply_query("pmin=abc"), Err(Error::Malformed));
        assert_eq!(a.apply_query("pmin=10&&pmax=20"), Err(Error::Malformed));
        assert_eq!(a.apply_query("pmin="), Err(Error::Malformed));
    }

    #[test]
    fn lt_must_be_below_gt() {
        let mut a = Attributes::default();
        a.set("lt", Some("50")).unwrap();
        a.set("gt", Some("42")).unwrap();
        assert_eq!(a.validate(), Err(Error::Malformed), "lt >= gt");

        let mut a = Attributes::default();
        a.set("lt", Some("42")).unwrap();
        a.set("gt", Some("42")).unwrap();
        assert_eq!(a.validate(), Err(Error::Malformed), "equal is not below");

        let mut a = Attributes::default();
        a.set("lt", Some("42.2")).unwrap();
        a.set("gt", Some("50")).unwrap();
        assert_eq!(a.validate(), Ok(()));
    }

    #[test]
    fn step_must_fit_between_lt_and_gt() {
        let mut a = Attributes::default();
        a.set("lt", Some("10")).unwrap();
        a.set("gt", Some("20")).unwrap();
        // lt + 2*st < gt  →  10 + 2*4 = 18 < 20 ✓
        a.set("st", Some("4")).unwrap();
        assert_eq!(a.validate(), Ok(()));
        // 10 + 2*5 = 20, not < 20 ✗
        a.set("st", Some("5")).unwrap();
        assert_eq!(a.validate(), Err(Error::Malformed));
    }

    #[test]
    fn epmin_must_be_below_epmax() {
        let mut a = Attributes::default();
        a.set("epmin", Some("30")).unwrap();
        a.set("epmax", Some("30")).unwrap();
        assert_eq!(a.validate(), Err(Error::Malformed));
        a.set("epmax", Some("31")).unwrap();
        assert_eq!(a.validate(), Ok(()));
    }

    #[test]
    fn inconsistent_pmax_is_ignored_not_rejected() {
        let mut a = Attributes::default();
        a.set("pmin", Some("60")).unwrap();
        a.set("pmax", Some("30")).unwrap();
        assert_eq!(a.validate(), Ok(()), "pmax < pmin is not a rejection");
        assert_eq!(a.effective_pmax(), None, "but pmax is ignored");

        a.set("pmax", Some("0")).unwrap();
        assert_eq!(a.effective_pmax(), None, "zero means ignore");

        a.set("pmax", Some("90")).unwrap();
        assert_eq!(a.effective_pmax(), Some(90));
    }

    #[test]
    fn deeper_levels_prevail_over_shallower() {
        let mut object = Attributes::default();
        object.set("pmin", Some("10")).unwrap();
        object.set("pmax", Some("300")).unwrap();

        let mut resource = Attributes::default();
        resource.set("pmax", Some("60")).unwrap();

        let effective = Attributes::resolve(&[&object, &resource]);
        assert_eq!(effective.pmin, Some(10), "inherited from the object");
        assert_eq!(effective.pmax, Some(60), "resource wins");
    }

    #[test]
    fn table_resolves_inheritance_along_the_path() {
        let mut table = AttrTable::<8>::new();
        let mut object = Attributes::default();
        object.set("pmin", Some("10")).unwrap();
        table.set(sid(1), p("/3"), object).unwrap();

        let mut instance = Attributes::default();
        instance.set("pmax", Some("60")).unwrap();
        table.set(sid(1), p("/3/0"), instance).unwrap();

        let mut resource = Attributes::default();
        resource.set("pmax", Some("30")).unwrap();
        table.set(sid(1), p("/3/0/7"), resource).unwrap();

        let eff = table.effective(sid(1), p("/3/0/7"));
        assert_eq!(eff.pmin, Some(10), "from the object");
        assert_eq!(eff.pmax, Some(30), "resource overrides the instance");

        // A sibling resource inherits the instance value instead.
        let eff = table.effective(sid(1), p("/3/0/1"));
        assert_eq!(eff.pmax, Some(60));
    }

    #[test]
    fn attributes_do_not_leak_between_servers() {
        let mut table = AttrTable::<8>::new();
        let mut a1 = Attributes::default();
        a1.set("gt", Some("50")).unwrap();
        table.set(sid(1), p("/3/0/7"), a1).unwrap();

        let mut a2 = Attributes::default();
        a2.set("gt", Some("80")).unwrap();
        table.set(sid(2), p("/3/0/7"), a2).unwrap();

        assert_eq!(
            table.effective(sid(1), p("/3/0/7")).gt.unwrap().value(),
            50.0
        );
        assert_eq!(
            table.effective(sid(2), p("/3/0/7")).gt.unwrap().value(),
            80.0
        );
        assert!(
            table.effective(sid(3), p("/3/0/7")).is_empty(),
            "a third server sees nothing"
        );
    }

    #[test]
    fn table_rejects_invalid_sets_and_bounds_capacity() {
        let mut table = AttrTable::<1>::new();
        let mut bad = Attributes::default();
        bad.set("lt", Some("50")).unwrap();
        bad.set("gt", Some("10")).unwrap();
        assert_eq!(table.set(sid(1), p("/3/0/7"), bad), Err(Error::Malformed));
        assert!(table.is_empty(), "an invalid set stores nothing");

        let mut ok = Attributes::default();
        ok.set("pmin", Some("1")).unwrap();
        table.set(sid(1), p("/3/0/7"), ok).unwrap();
        assert_eq!(
            table.set(sid(1), p("/3/0/8"), ok),
            Err(Error::CapacityExceeded)
        );
        // Re-setting an existing key reuses its slot rather than needing a new one.
        table.set(sid(1), p("/3/0/7"), ok).unwrap();
    }

    #[test]
    fn clearing_every_attribute_frees_the_slot() {
        let mut table = AttrTable::<2>::new();
        let mut a = Attributes::default();
        a.set("pmin", Some("5")).unwrap();
        table.set(sid(1), p("/3/0"), a).unwrap();
        assert_eq!(table.len(), 1);

        table.set(sid(1), p("/3/0"), Attributes::default()).unwrap();
        assert_eq!(table.len(), 0, "empty set releases the entry");
        assert!(table.get(sid(1), p("/3/0")).is_none());
    }

    #[test]
    fn forgetting_a_server_and_a_subtree() {
        let mut table = AttrTable::<8>::new();
        let mut a = Attributes::default();
        a.set("pmin", Some("1")).unwrap();

        table.set(sid(1), p("/3/0"), a).unwrap();
        table.set(sid(1), p("/3/0/7"), a).unwrap();
        table.set(sid(1), p("/4/0"), a).unwrap();
        table.set(sid(2), p("/3/0"), a).unwrap();
        assert_eq!(table.len(), 4);

        table.forget_subtree(p("/3/0"));
        assert_eq!(table.len(), 1, "both servers' /3/0 subtree entries go");
        assert!(table.get(sid(1), p("/4/0")).is_some());

        table.forget_server(sid(1));
        assert!(table.is_empty());
    }

    #[test]
    fn serialises_in_the_specs_parameter_order() {
        let mut a = Attributes::default();
        a.apply_query("pmin=10&pmax=60&gt=50&lt=42.2&st=1.5")
            .unwrap();
        let mut scratch = [0u8; 96];
        let n = params_str(&a, &mut scratch);
        assert_eq!(
            core::str::from_utf8(&scratch[..n]).unwrap(),
            ";pmin=10;pmax=60;gt=50;lt=42.2;st=1.5"
        );
    }

    #[test]
    fn empty_attributes_serialise_to_nothing() {
        let a = Attributes::default();
        assert!(a.is_empty());
        let mut scratch = [0u8; 96];
        assert_eq!(params_str(&a, &mut scratch), 0);
    }

    #[test]
    fn serialisation_reports_a_short_buffer() {
        let mut a = Attributes::default();
        a.set("pmin", Some("100")).unwrap();
        let mut small = [0u8; 4];
        let mut w = Writer::new(&mut small);
        assert_eq!(a.write_params(&mut w), Err(Error::BufferTooSmall));
    }
}
