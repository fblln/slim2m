//! CoRE Link Format (RFC 6690) — mandatory for the client (Core 1.2.2 §7.5).
//!
//! Two places need it, which is why it is not optional: the object list in a Register
//! payload, and every Discover response. Core §6.3.2 shows the exact shape:
//!
//! ```text
//! </3>;pmin=10,</3/0>;pmax=60,</3/0/1>,</3/0/6>;dim=2,</3/0/7>;dim=2;gt=50;lt=42.2
//! ```
//!
//! Everything here writes into a caller-supplied `&mut [u8]` and never allocates, in
//! keeping with the sans-I/O design (ARCHITECTURE.md §3).

use crate::{attr::Attributes, Error, Path};

/// A bounded cursor over a caller-owned buffer.
///
/// The alternative would be `core::fmt::Write`, which drags in the formatting machinery
/// this crate deliberately avoids — measured at 1.5–3 kB on AVR-class targets. Writing
/// digits by hand costs about thirty bytes of code.
pub struct Writer<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl<'a> Writer<'a> {
    /// Wrap a buffer.
    pub fn new(buf: &'a mut [u8]) -> Writer<'a> {
        Writer { buf, len: 0 }
    }

    /// Bytes written so far.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether nothing has been written.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The bytes written so far.
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    /// Append one byte.
    pub fn push(&mut self, byte: u8) -> Result<(), Error> {
        if self.len == self.buf.len() {
            return Err(Error::BufferTooSmall);
        }
        self.buf[self.len] = byte;
        self.len += 1;
        Ok(())
    }

    /// Append a string.
    pub fn push_str(&mut self, s: &str) -> Result<(), Error> {
        for byte in s.as_bytes() {
            self.push(*byte)?;
        }
        Ok(())
    }

    /// Append a decimal integer.
    ///
    /// Hand-rolled rather than via `core::fmt`: 20 digits is enough for `u64::MAX`, and
    /// the loop emits least-significant first into a scratch array, then reverses.
    pub fn push_u64(&mut self, mut value: u64) -> Result<(), Error> {
        let mut digits = [0u8; 20];
        let mut n = 0;
        loop {
            digits[n] = b'0' + (value % 10) as u8;
            value /= 10;
            n += 1;
            if value == 0 {
                break;
            }
        }
        while n > 0 {
            n -= 1;
            self.push(digits[n])?;
        }
        Ok(())
    }

    /// Append a path in CoRE Link target form: `</3/0/7>`, or `</>` for root.
    pub fn push_path(&mut self, path: Path) -> Result<(), Error> {
        self.push_prefixed_path("", path)
    }

    /// Append a path below an already validated Alternate Path.
    ///
    /// `prefix` is empty for the normal root, or a leading-slash path without a trailing
    /// slash such as `/lwm2m`.
    pub fn push_prefixed_path(&mut self, prefix: &str, path: Path) -> Result<(), Error> {
        self.push(b'<')?;
        if prefix.is_empty() && path == Path::ROOT {
            self.push(b'/')?;
        } else {
            self.push_str(prefix)?;
        }
        for id in path.ids() {
            self.push(b'/')?;
            self.push_u64(*id as u64)?;
        }
        self.push(b'>')
    }
}

/// Builds a comma-separated CoRE Link list, tracking whether a separator is due.
///
/// Separator handling is the only stateful part of link serialisation and the easiest
/// thing to get wrong at the boundaries — an empty list must produce no comma, and a
/// failed entry must not leave a dangling one.
pub struct LinkList<'a> {
    writer: Writer<'a>,
    entries: usize,
}

impl<'a> LinkList<'a> {
    /// Start an empty list over `buf`.
    pub fn new(buf: &'a mut [u8]) -> LinkList<'a> {
        LinkList {
            writer: Writer::new(buf),
            entries: 0,
        }
    }

    /// Number of entries written.
    pub fn entries(&self) -> usize {
        self.entries
    }

    /// The serialised list.
    pub fn as_bytes(&self) -> &[u8] {
        self.writer.as_bytes()
    }

    /// The serialised list as a string. Always valid UTF-8: everything written is ASCII.
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(self.writer.as_bytes()).unwrap_or("")
    }

    fn separator(&mut self) -> Result<(), Error> {
        if self.entries > 0 {
            self.writer.push(b',')?;
        }
        Ok(())
    }

    /// Append a bare entry: `</3/0/1>`.
    pub fn push(&mut self, path: Path) -> Result<(), Error> {
        self.push_prefixed("", path)
    }

    /// Append a bare entry below `prefix`.
    pub fn push_prefixed(&mut self, prefix: &str, path: Path) -> Result<(), Error> {
        self.separator()?;
        self.writer.push_prefixed_path(prefix, path)?;
        self.entries += 1;
        Ok(())
    }

    /// Append an entry with a `dim` parameter and/or notification attributes, as Discover
    /// responses do: `</3/0/7>;dim=2;gt=50;lt=42.2`.
    ///
    /// `dim` is reported only for multiple-instance resources, and only the attributes
    /// belonging to the requesting server may be passed here — Core §6.3.2 requires that
    /// a Discover response carry that server's attributes and no other's.
    pub fn push_annotated(
        &mut self,
        path: Path,
        dim: Option<u16>,
        attrs: Option<&Attributes>,
    ) -> Result<(), Error> {
        self.push_annotated_prefixed("", path, dim, attrs)
    }

    /// Append an annotated Discover entry below `prefix`.
    pub fn push_annotated_prefixed(
        &mut self,
        prefix: &str,
        path: Path,
        dim: Option<u16>,
        attrs: Option<&Attributes>,
    ) -> Result<(), Error> {
        self.separator()?;
        self.writer.push_prefixed_path(prefix, path)?;
        if let Some(dim) = dim {
            self.writer.push_str(";dim=")?;
            self.writer.push_u64(dim as u64)?;
        }
        if let Some(attrs) = attrs {
            attrs.write_params(&mut self.writer)?;
        }
        self.entries += 1;
        Ok(())
    }

    /// Append an object entry for a Register payload, optionally with its object version:
    /// `</3>;ver=1.1`.
    ///
    /// Object versioning is mandatory in the Register payload when an object's version is
    /// not 1.0 (Core §7.2.3).
    pub fn push_object(&mut self, path: Path, version: Option<(u8, u8)>) -> Result<(), Error> {
        self.push_object_prefixed("", path, version)
    }

    /// Append a versioned Register Object entry below `prefix`.
    pub fn push_object_prefixed(
        &mut self,
        prefix: &str,
        path: Path,
        version: Option<(u8, u8)>,
    ) -> Result<(), Error> {
        self.separator()?;
        self.writer.push_prefixed_path(prefix, path)?;
        if let Some((major, minor)) = version {
            self.writer.push_str(";ver=")?;
            self.writer.push_u64(major as u64)?;
            self.writer.push(b'.')?;
            self.writer.push_u64(minor as u64)?;
        }
        self.entries += 1;
        Ok(())
    }

    /// Append the root entry a Register payload may carry: `</>;rt="oma.lwm2m"`.
    pub fn push_root(&mut self) -> Result<(), Error> {
        self.push_root_at("")
    }

    /// Append the `oma.lwm2m` root entry at an Alternate Path.
    pub fn push_root_at(&mut self, prefix: &str) -> Result<(), Error> {
        self.separator()?;
        self.writer.push_prefixed_path(prefix, Path::ROOT)?;
        self.writer.push_str(";rt=\"oma.lwm2m\"")?;
        self.entries += 1;
        Ok(())
    }

    /// Append the root metadata used by Bootstrap-Discover: `</>;lwm2m=1.2`.
    pub fn push_bootstrap_root(&mut self, version: (u8, u8)) -> Result<(), Error> {
        self.separator()?;
        self.writer.push_path(Path::ROOT)?;
        self.writer.push_str(";lwm2m=")?;
        self.writer.push_u64(version.0 as u64)?;
        self.writer.push(b'.')?;
        self.writer.push_u64(version.1 as u64)?;
        self.entries += 1;
        Ok(())
    }

    /// Append a Bootstrap-Discover account instance with optional `ssid` and `uri`.
    ///
    /// A Bootstrap-Server Security instance passes neither parameter because no Short
    /// Server ID is defined for that account.
    pub fn push_bootstrap_account(
        &mut self,
        path: Path,
        short_server_id: Option<u16>,
        uri: Option<&str>,
    ) -> Result<(), Error> {
        self.separator()?;
        self.writer.push_path(path)?;
        if let Some(short_server_id) = short_server_id {
            self.writer.push_str(";ssid=")?;
            self.writer.push_u64(short_server_id as u64)?;
        }
        if let Some(uri) = uri {
            self.writer.push_str(";uri=\"")?;
            for byte in uri.bytes() {
                if matches!(byte, b'"' | b'\\') {
                    self.writer.push(b'\\')?;
                }
                self.writer.push(byte)?;
            }
            self.writer.push(b'"')?;
        }
        self.entries += 1;
        Ok(())
    }

    /// Finish, returning the number of bytes written.
    pub fn finish(self) -> usize {
        self.writer.len()
    }
}

// ---------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------

/// One `link-value` from a CoRE Link document: a target and its parameters.
///
/// Borrows the source text and copies nothing, so a whole Discover response can be
/// walked from a receive buffer with no allocation. Parameters are parsed lazily —
/// most callers want one or two of them, and scanning the rest costs nothing if
/// nobody asks.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Link<'a> {
    target: &'a str,
    params: &'a str,
}

impl<'a> Link<'a> {
    /// The raw URI-Reference between the angle brackets, e.g. `/3/0/7`.
    ///
    /// Raw rather than a [`Path`] because an Alternate Path registration (Transport
    /// §6.4.1) produces targets like `/lwm2m/3/0` that are perfectly valid CoRE Link
    /// and not valid LwM2M paths. Use [`Link::path`] when a path is what you need.
    pub fn target(&self) -> &'a str {
        self.target
    }

    /// The target as an LwM2M [`Path`].
    ///
    /// Returns [`Error::Malformed`] for targets outside the four-level numeric form.
    pub fn path(&self) -> Result<Path, Error> {
        Path::parse(self.target)
    }

    /// Iterate the link parameters as `(name, value)`, value absent for a bare flag.
    ///
    /// Quoted values are returned with the quotes stripped and quoted-pairs left as
    /// written — no unescaping, because nothing LwM2M puts in a link parameter needs it
    /// and an unescape would need a buffer to write into.
    pub fn params(&self) -> Params<'a> {
        Params { rest: self.params }
    }

    /// The value of one parameter, or `None` if it is absent or a bare flag.
    pub fn param(&self, name: &str) -> Option<&'a str> {
        self.params()
            .flatten()
            .find(|(n, _)| *n == name)
            .and_then(|(_, v)| v)
    }

    /// `dim`, the number of instances of a multiple-instance resource (§7.3.1).
    pub fn dim(&self) -> Option<u16> {
        self.param("dim")?.parse().ok()
    }

    /// `ver`, the object version as `(major, minor)` (§7.2.2).
    pub fn version(&self) -> Option<(u8, u8)> {
        let (major, minor) = self.param("ver")?.split_once('.')?;
        Some((major.parse().ok()?, minor.parse().ok()?))
    }

    /// `rt`, the resource type — `oma.lwm2m` on the root link of a Register payload.
    pub fn rt(&self) -> Option<&'a str> {
        self.param("rt")
    }

    /// `ssid`, the Short Server ID a Bootstrap-Discover response carries (§6.1.7.3).
    pub fn ssid(&self) -> Option<u16> {
        self.param("ssid")?.parse().ok()
    }

    /// Collect the `<NOTIFICATION>` class attributes into an [`Attributes`].
    ///
    /// Parameters that are not notification attributes — `dim`, `ver`, `rt`, `ssid`,
    /// `uri`, `obs`, `title` — are skipped rather than rejected: a Discover response
    /// legitimately mixes them, and [`Attributes::set`] refuses anything it does not
    /// know. Cross-attribute consistency is *not* checked here; call
    /// [`Attributes::validate`] once the whole set is in.
    pub fn attributes(&self) -> Result<Attributes, Error> {
        let mut out = Attributes::default();
        for param in self.params() {
            let (name, value) = param?;
            match out.set(name, value) {
                Ok(()) => {}
                // Not a notification attribute. Only tolerated for the parameters that
                // legitimately appear alongside them; a genuine typo still surfaces.
                Err(Error::NotFound)
                    if matches!(
                        name,
                        "dim" | "ver" | "rt" | "ssid" | "uri" | "obs" | "title" | "ct" | "sz"
                    ) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(out)
    }
}

/// Iterator over one link's parameters. See [`Link::params`].
pub struct Params<'a> {
    /// Remaining text, always either empty or starting with `;`.
    rest: &'a str,
}

impl<'a> Iterator for Params<'a> {
    type Item = Result<(&'a str, Option<&'a str>), Error>;

    fn next(&mut self) -> Option<Self::Item> {
        let body = self.rest.strip_prefix(';')?;
        let end = match unquoted(body, b';') {
            Some(end) => end,
            None => {
                self.rest = "";
                return Some(Err(Error::Malformed)); // unterminated quoted-string
            }
        };
        let (field, rest) = body.split_at(end);
        self.rest = rest;
        if field.is_empty() {
            return Some(Err(Error::Malformed)); // `;;`
        }
        Some(match field.split_once('=') {
            None => Ok((field, None)),
            Some(("", _)) => Err(Error::Malformed),
            Some((name, value)) => Ok((name, Some(unquote(value)))),
        })
    }
}

/// Reader over a CoRE Link document (RFC 6690 §2), the counterpart of [`LinkList`].
///
/// Yields one [`Link`] per `link-value`. Needed by Bootstrap-Discover, which is the one
/// place the client has to *read* link format rather than write it.
///
/// ```
/// use slim2m_core::link::LinkReader;
/// let mut links = LinkReader::new("</3>;pmin=10,</3/0/7>;dim=2");
/// let first = links.next().unwrap().unwrap();
/// assert_eq!(first.target(), "/3");
/// assert_eq!(first.attributes().unwrap().pmin, Some(10));
/// assert_eq!(links.next().unwrap().unwrap().dim(), Some(2));
/// assert!(links.next().is_none());
/// ```
pub struct LinkReader<'a> {
    rest: &'a str,
    /// A comma was consumed, so another link-value is required. This is what makes a
    /// trailing comma an error rather than a silently empty entry.
    expect_more: bool,
    done: bool,
}

impl<'a> LinkReader<'a> {
    /// Read `text` as a CoRE Link document.
    pub fn new(text: &'a str) -> LinkReader<'a> {
        LinkReader {
            rest: text,
            expect_more: false,
            done: false,
        }
    }
}

impl<'a> Iterator for LinkReader<'a> {
    type Item = Result<Link<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let text = self.rest.trim_matches(|c: char| c == ' ' || c == '\t');
        if text.is_empty() {
            self.done = true;
            // An empty document is an empty list; an empty *entry* is malformed.
            return self.expect_more.then_some(Err(Error::Malformed));
        }

        // Split at the first comma outside a quoted-string. A comma inside `rt="a,b"`
        // is data, not a separator — the same trap as the one in `exec::Arguments`.
        let end = match unquoted(text, b',') {
            Some(end) => end,
            None => {
                self.done = true;
                return Some(Err(Error::Malformed));
            }
        };
        let (item, rest) = text.split_at(end);
        match rest.strip_prefix(',') {
            Some(rest) => {
                self.rest = rest;
                self.expect_more = true;
            }
            None => {
                self.rest = "";
                self.expect_more = false;
            }
        }
        Some(parse_link(item.trim()))
    }
}

fn parse_link(text: &str) -> Result<Link<'_>, Error> {
    let body = text.strip_prefix('<').ok_or(Error::Malformed)?;
    let end = body.find('>').ok_or(Error::Malformed)?;
    let params = &body[end + 1..];
    // Anything after `>` must be parameters, so it starts with `;` or is empty.
    if !params.is_empty() && !params.starts_with(';') {
        return Err(Error::Malformed);
    }
    let link = Link {
        target: &body[..end],
        params,
    };
    // Validate the parameter structure now rather than at first read. A `Link` that
    // parsed but whose parameters are malformed is a trap: most callers ask for one
    // parameter by name and would never see the error.
    for param in link.params() {
        param?;
    }
    Ok(link)
}

/// Offset of the first `delim` in `s` that is outside a quoted-string, or the length of
/// `s` if there is none. `None` if a quoted-string is left open.
fn unquoted(s: &str, delim: u8) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut quoted = false;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => quoted = !quoted,
            b'\\' if quoted => i += 1, // quoted-pair: the next byte is literal
            b if b == delim && !quoted => return Some(i),
            _ => {}
        }
        i += 1;
    }
    if quoted {
        None
    } else {
        Some(bytes.len())
    }
}

/// Strip the surrounding quotes from a quoted-string, leaving a ptoken untouched.
fn unquote(value: &str) -> &str {
    value
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .unwrap_or(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Path {
        Path::parse(s).unwrap()
    }

    #[test]
    fn writes_integers_without_core_fmt() {
        let mut buf = [0u8; 32];
        let mut w = Writer::new(&mut buf);
        w.push_u64(0).unwrap();
        w.push(b' ').unwrap();
        w.push_u64(7).unwrap();
        w.push(b' ').unwrap();
        w.push_u64(65534).unwrap();
        w.push(b' ').unwrap();
        w.push_u64(18_446_744_073_709_551_615).unwrap();
        assert_eq!(
            core::str::from_utf8(w.as_bytes()).unwrap(),
            "0 7 65534 18446744073709551615"
        );
    }

    #[test]
    fn writes_paths_at_every_depth() {
        for (path, expected) in [
            ("/", "</>"),
            ("/3", "</3>"),
            ("/3/0", "</3/0>"),
            ("/3/0/7", "</3/0/7>"),
            ("/3/0/7/1", "</3/0/7/1>"),
        ] {
            let mut buf = [0u8; 32];
            let mut w = Writer::new(&mut buf);
            w.push_path(p(path)).unwrap();
            assert_eq!(core::str::from_utf8(w.as_bytes()).unwrap(), expected);
        }
    }

    #[test]
    fn empty_list_has_no_separator() {
        let mut buf = [0u8; 8];
        let list = LinkList::new(&mut buf);
        assert_eq!(list.entries(), 0);
        assert_eq!(list.as_str(), "");
    }

    #[test]
    fn separators_appear_between_entries_only() {
        let mut buf = [0u8; 64];
        let mut list = LinkList::new(&mut buf);
        list.push(p("/1/0")).unwrap();
        list.push(p("/3/0")).unwrap();
        list.push(p("/5/0")).unwrap();
        assert_eq!(list.as_str(), "</1/0>,</3/0>,</5/0>");
        assert_eq!(list.entries(), 3);
    }

    #[test]
    fn alternate_path_prefixes_root_objects_and_instances() {
        let mut buf = [0u8; 128];
        let mut list = LinkList::new(&mut buf);
        list.push_root_at("/lwm2m").unwrap();
        list.push_object_prefixed("/lwm2m", p("/3"), Some((1, 1)))
            .unwrap();
        list.push_prefixed("/lwm2m", p("/3/0")).unwrap();
        assert_eq!(
            list.as_str(),
            r#"</lwm2m>;rt="oma.lwm2m",</lwm2m/3>;ver=1.1,</lwm2m/3/0>"#
        );
    }

    /// The exact example from Core §6.3.2 for `Discover /3`.
    #[test]
    fn reproduces_the_specs_discover_example() {
        use crate::attr::Attributes;

        let mut buf = [0u8; 256];
        let mut list = LinkList::new(&mut buf);

        let mut object_attrs = Attributes::default();
        object_attrs.set("pmin", Some("10")).unwrap();
        list.push_annotated(p("/3"), None, Some(&object_attrs))
            .unwrap();

        let mut instance_attrs = Attributes::default();
        instance_attrs.set("pmax", Some("60")).unwrap();
        list.push_annotated(p("/3/0"), None, Some(&instance_attrs))
            .unwrap();

        for r in ["/3/0/1", "/3/0/2", "/3/0/3", "/3/0/4"] {
            list.push(p(r)).unwrap();
        }
        list.push_annotated(p("/3/0/6"), Some(2), None).unwrap();

        let mut r7 = Attributes::default();
        r7.set("gt", Some("50")).unwrap();
        r7.set("lt", Some("42.2")).unwrap();
        list.push_annotated(p("/3/0/7"), Some(2), Some(&r7))
            .unwrap();

        list.push_annotated(p("/3/0/8"), Some(2), None).unwrap();
        list.push(p("/3/0/11")).unwrap();
        list.push(p("/3/0/16")).unwrap();

        // Single literal, no `String`: this crate is `no_std`, so `str::replace` (which
        // allocates) is unavailable even in tests.
        assert_eq!(
            list.as_str(),
            "</3>;pmin=10,</3/0>;pmax=60,</3/0/1>,</3/0/2>,</3/0/3>,</3/0/4>,</3/0/6>;dim=2,</3/0/7>;dim=2;gt=50;lt=42.2,</3/0/8>;dim=2,</3/0/11>,</3/0/16>"
        );
    }

    #[test]
    fn object_versions_are_emitted_for_register() {
        let mut buf = [0u8; 64];
        let mut list = LinkList::new(&mut buf);
        list.push_root().unwrap();
        list.push_object(p("/1"), None).unwrap();
        list.push_object(p("/3"), Some((1, 1))).unwrap();
        assert_eq!(list.as_str(), "</>;rt=\"oma.lwm2m\",</1>,</3>;ver=1.1");
    }

    #[test]
    fn a_full_buffer_reports_rather_than_truncating() {
        let mut buf = [0u8; 6]; // fits "</1/0>" exactly
        let mut list = LinkList::new(&mut buf);
        list.push(p("/1/0")).unwrap();
        assert_eq!(list.as_str(), "</1/0>");
        // The separator alone no longer fits.
        assert_eq!(list.push(p("/3/0")), Err(Error::BufferTooSmall));
    }

    #[test]
    fn partial_entry_failure_is_visible_to_the_caller() {
        // Enough for the separator and part of the next path, but not all of it. The
        // caller must treat any error as "restart with a bigger buffer", which is why
        // Register and Discover size their buffers from the object list up front.
        let mut buf = [0u8; 9];
        let mut list = LinkList::new(&mut buf);
        list.push(p("/1/0")).unwrap();
        assert_eq!(list.push(p("/3/0/7")), Err(Error::BufferTooSmall));
    }

    // -----------------------------------------------------------------------
    // Reading
    // -----------------------------------------------------------------------

    fn read(text: &str) -> Result<(), Error> {
        for link in LinkReader::new(text) {
            link?;
        }
        Ok(())
    }

    /// The acceptance criterion that matters most: anything the writer emits, the
    /// reader takes back. Discover, Register and Bootstrap-Discover payloads all.
    #[test]
    fn round_trips_everything_the_writer_emits() {
        let mut attrs = Attributes::default();
        attrs.set("pmin", Some("10")).unwrap();
        attrs.set("gt", Some("50")).unwrap();
        attrs.set("lt", Some("42.2")).unwrap();

        let mut buf = [0u8; 256];
        let mut list = LinkList::new(&mut buf);
        list.push_root().unwrap();
        list.push_object(p("/3"), Some((1, 1))).unwrap();
        list.push(p("/3/0")).unwrap();
        list.push_annotated(p("/3/0/6"), Some(2), None).unwrap();
        list.push_annotated(p("/3/0/7"), Some(2), Some(&attrs))
            .unwrap();
        let text = list.as_str();

        let mut it = LinkReader::new(text);

        let root = it.next().unwrap().unwrap();
        assert_eq!(root.target(), "/");
        assert_eq!(root.path().unwrap(), Path::ROOT);
        assert_eq!(root.rt(), Some("oma.lwm2m"));

        let obj = it.next().unwrap().unwrap();
        assert_eq!(obj.path().unwrap(), p("/3"));
        assert_eq!(obj.version(), Some((1, 1)));

        let inst = it.next().unwrap().unwrap();
        assert_eq!(inst.path().unwrap(), p("/3/0"));
        assert_eq!(inst.dim(), None);
        assert!(inst.attributes().unwrap().is_empty());

        let res6 = it.next().unwrap().unwrap();
        assert_eq!(res6.dim(), Some(2));

        let res7 = it.next().unwrap().unwrap();
        assert_eq!(res7.path().unwrap(), p("/3/0/7"));
        assert_eq!(res7.dim(), Some(2));
        let a = res7.attributes().unwrap();
        assert_eq!(a.pmin, Some(10));
        assert_eq!(a.gt.unwrap().value(), 50.0);
        assert_eq!(a.lt.unwrap().text(), "42.2", "the exact text is preserved");

        assert!(it.next().is_none());
    }

    /// §6.3.2's own Discover example, read back rather than written.
    #[test]
    fn parses_the_specs_discover_example() {
        let text = "</3>;pmin=10,</3/0>;pmax=60,</3/0/1>,</3/0/6>;dim=2,\
                    </3/0/7>;dim=2;gt=50;lt=42.2";
        let targets: [(&str, Option<u16>); 5] = [
            ("/3", None),
            ("/3/0", None),
            ("/3/0/1", None),
            ("/3/0/6", Some(2)),
            ("/3/0/7", Some(2)),
        ];
        let mut seen = 0;
        for (link, (target, dim)) in LinkReader::new(text).zip(targets) {
            let link = link.unwrap();
            assert_eq!(link.target(), target);
            assert_eq!(link.dim(), dim);
            seen += 1;
        }
        assert_eq!(seen, 5);
    }

    /// A comma inside a quoted parameter value is data, not a separator. This is the
    /// same trap that `exec::Arguments` fell into: splitting before parsing quotes.
    #[test]
    fn a_comma_inside_a_quoted_value_is_not_a_separator() {
        let mut it = LinkReader::new(r#"</3>;rt="a,b;c",</4>"#);
        let first = it.next().unwrap().unwrap();
        assert_eq!(first.target(), "/3");
        assert_eq!(first.rt(), Some("a,b;c"), "quotes stripped, content intact");
        assert_eq!(it.next().unwrap().unwrap().target(), "/4");
        assert!(it.next().is_none());
    }

    #[test]
    fn bare_flags_and_absent_parameters_are_distinguished() {
        let link = LinkReader::new("</3/0>;obs;ct=11543")
            .next()
            .unwrap()
            .unwrap();
        let mut params = link.params();
        assert_eq!(params.next().unwrap().unwrap(), ("obs", None));
        assert_eq!(params.next().unwrap().unwrap(), ("ct", Some("11543")));
        assert!(params.next().is_none());
        // `param` reports a value, so a bare flag reads as absent through it.
        assert_eq!(link.param("obs"), None);
        assert_eq!(link.param("ct"), Some("11543"));
        assert_eq!(link.param("nothing"), None);
    }

    #[test]
    fn an_empty_document_is_an_empty_list() {
        assert!(LinkReader::new("").next().is_none());
        assert!(LinkReader::new("   ").next().is_none());
    }

    #[test]
    fn rejects_what_rfc_6690_excludes() {
        for bad in [
            "/3",                   // no angle brackets
            "</3",                  // unterminated target
            "3>",                   // no opening bracket
            "</3>junk",             // junk between the target and the parameters
            "</3>;",                // empty parameter
            "</3>;;pmin=1",         // empty parameter in the middle
            "</3>;=10",             // parameter with no name
            "</3>,",                // trailing separator
            "</3>,,</4>",           // empty link-value
            ",</3>",                // leading separator
            r#"</3>;rt="unclosed"#, // unterminated quoted-string
        ] {
            assert!(read(bad).is_err(), "accepted {bad:?}");
        }
    }

    /// Parameters that are not notification attributes are skipped, but a genuine typo
    /// still surfaces — otherwise `pmim=10` would silently do nothing.
    #[test]
    fn attributes_skip_link_metadata_but_not_typos() {
        let link = LinkReader::new(r#"</3/0/7>;dim=2;ver=1.1;rt="x";title="y";pmax=60"#)
            .next()
            .unwrap()
            .unwrap();
        assert_eq!(link.attributes().unwrap().pmax, Some(60));

        let typo = LinkReader::new("</3/0/7>;pmim=10").next().unwrap().unwrap();
        assert_eq!(typo.attributes(), Err(Error::NotFound));

        // A structurally fine link whose attribute value is the wrong type parses, and
        // fails when the attributes are actually collected. The distinction matters:
        // Discover must not reject a document because one attribute is unreadable.
        let bad_value = LinkReader::new("</3/0/7>;pmin=notanumber")
            .next()
            .unwrap()
            .expect("structurally valid");
        assert_eq!(bad_value.attributes(), Err(Error::Malformed));
    }

    /// An Alternate Path target (Transport §6.4.1) is valid CoRE Link and not a valid
    /// LwM2M path. The reader must hand it back rather than refuse the whole document.
    #[test]
    fn a_non_numeric_target_parses_but_is_not_a_path() {
        let link = LinkReader::new(r#"</lwm2m>;rt="oma.lwm2m",</lwm2m/3/0>"#)
            .next()
            .unwrap()
            .unwrap();
        assert_eq!(link.target(), "/lwm2m");
        assert_eq!(link.path(), Err(Error::Malformed));
        assert_eq!(link.rt(), Some("oma.lwm2m"));
    }

    #[test]
    fn whitespace_between_entries_is_tolerated() {
        let mut it = LinkReader::new(" </3>;pmin=10 , </4> ");
        assert_eq!(it.next().unwrap().unwrap().target(), "/3");
        assert_eq!(it.next().unwrap().unwrap().target(), "/4");
        assert!(it.next().is_none());
    }
}
