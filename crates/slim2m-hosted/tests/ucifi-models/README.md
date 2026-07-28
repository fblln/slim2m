# uCIFI object models

OMA DDF (XML) definitions for the uCIFI Smart City objects this repository implements,
taken verbatim from the [LwM2M object registry](https://github.com/OpenMobileAlliance/lwm2m-registry)
(`prod` branch). Each file carries its own **BSD-3-Clause** header, © uCIFI Alliance and
Open Mobile Alliance — unlike the OMA specification PDFs in `spec/`, these are
redistributable, which is why they are committed rather than gitignored.

They are here for one reason: **Leshan cannot check a type it does not know.** Without
`-m`, its demo server decodes every resource of an unregistered object as a String, so an
assertion that `/3416/0/3` is an Integer would pass against a client that encoded it as
text. Handing Leshan the same definitions a conformance suite would use makes its decoder
the oracle for the declared type, not just for the value.

These files are also the source of truth for `slim2m_core::smartcity`'s resource tables.
The Smart City ETS says which resources are mandatory; only the registry says what type
they are.

## The one local change

`3457.xml` is **not** byte-identical to the published file. The published version closes
`</Resources>` before Items 100–103 (Transaction start/end/timeout/error), leaving four
`<Item>` elements as direct children of `<Object>`, where the DDF schema requires
`<Description2>`. Leshan rejects the whole file for it — `InvalidDDFFileException:
cvc-complex-type.2.4.a` — so Program Manager silently falls back to being decoded as
all-Strings, which is exactly the failure mode `-m` exists to prevent.

The local copy moves that one closing tag to after Item 103. Nothing else is changed: the
resource set, its types and the licence header are untouched, and the file parses to the
same 21 resources the published one describes. Recorded as an interop finding in
`CONFORMANCE.md` §10.

Re-fetching (below) will restore the defect. Check `3457.xml` parses before trusting a
refreshed set:

```sh
python3 -c "import xml.etree.ElementTree as E; E.parse('3457.xml')"
```

To refresh:

```sh
just ucifi-models
```
