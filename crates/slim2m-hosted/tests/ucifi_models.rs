//! The vendored uCIFI object models are evidence, so they are checked like evidence.
//!
//! `leshan_smartcity.rs` hands these files to Leshan and then treats Leshan's decoding as
//! the oracle for every declared resource type. That argument only holds if the files are
//! what they claim to be: if one silently changes, "Leshan agreed with us" degrades to
//! "Leshan agreed with a file we also control".
//!
//! Two things can change them. `just ucifi-models` re-fetches from upstream — which
//! restores a defect in `3457.xml`, see `PROVENANCE.toml`. And a well-meaning edit could
//! "fix" a type that we, not the registry, got wrong. Both are caught here, at the
//! earliest stage: this test fails before any Leshan JVM starts, so a provenance failure
//! never presents itself as an interop failure.
//!
//! No network access and no JVM — it reads two files off disk.

use std::path::PathBuf;

/// One row of `PROVENANCE.toml`.
#[derive(Debug, PartialEq)]
struct Model {
    object: u16,
    sha256: String,
    object_version: String,
    lwm2m_version: String,
    resources: usize,
    patched: bool,
}

fn models_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/ucifi-models")
}

/// Read the manifest.
///
/// Hand-parsed rather than pulled through a TOML crate: the file is a flat list of
/// `key = "value"` under `[[model]]` headers, and a test-only dependency that the release
/// build would also have to carry is a poor trade for twenty lines.
fn manifest() -> Vec<Model> {
    let path = models_dir().join("PROVENANCE.toml");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    let mut models = Vec::new();
    let mut current: Option<Model> = None;
    for line in text.lines() {
        let line = line.trim();
        if line == "[[model]]" {
            if let Some(model) = current.take() {
                models.push(model);
            }
            current = Some(Model {
                object: 0,
                sha256: String::new(),
                object_version: String::new(),
                lwm2m_version: String::new(),
                resources: 0,
                patched: false,
            });
            continue;
        }
        let Some(model) = current.as_mut() else {
            continue;
        };
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim().trim_matches('"');
        match key.trim() {
            "object" => model.object = value.parse().expect("object id"),
            "sha256" => model.sha256 = value.to_string(),
            "object_version" => model.object_version = value.to_string(),
            "lwm2m_version" => model.lwm2m_version = value.to_string(),
            "resources" => model.resources = value.parse().expect("resource count"),
            "patched" => model.patched = value == "true",
            _ => {}
        }
    }
    models.extend(current);
    models
}

/// SHA-256 of a byte slice.
///
/// FIPS 180-4, about forty lines. Written out because the alternative is a dependency for
/// one test, and because a digest whose implementation is checked against the published
/// test vectors (below) is as trustworthy here as one from a crate.
fn sha256(message: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    // Pad to a multiple of 64 bytes: a 0x80 byte, zeroes, then the length in bits.
    let mut padded = message.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&(message.len() as u64 * 8).to_be_bytes());

    for block in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (index, word) in block.chunks_exact(4).enumerate() {
            w[index] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for index in 16..64 {
            let s0 = w[index - 15].rotate_right(7)
                ^ w[index - 15].rotate_right(18)
                ^ (w[index - 15] >> 3);
            let s1 = w[index - 2].rotate_right(17)
                ^ w[index - 2].rotate_right(19)
                ^ (w[index - 2] >> 10);
            w[index] = w[index - 16]
                .wrapping_add(s0)
                .wrapping_add(w[index - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for index in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let choose = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(choose)
                .wrapping_add(K[index])
                .wrapping_add(w[index]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let majority = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(majority);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (slot, value) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(value);
        }
    }

    h.iter().map(|word| format!("{word:08x}")).collect()
}

/// The XML values `PROVENANCE.toml` records, scraped without an XML parser.
fn declared(xml: &str, tag: &str) -> String {
    let open = format!("<{tag}>");
    let (_, rest) = xml
        .split_once(&open)
        .unwrap_or_else(|| panic!("no <{tag}> element"));
    let (value, _) = rest
        .split_once(&format!("</{tag}>"))
        .unwrap_or_else(|| panic!("unterminated <{tag}>"));
    value.trim().to_string()
}

#[test]
fn the_digest_implementation_matches_the_published_test_vectors() {
    // The manifest check below is only as trustworthy as this function, and a digest that
    // is subtly wrong would agree with itself forever. These are the FIPS 180-4 vectors.
    assert_eq!(
        sha256(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    // Long enough to need a second padding block, which is where the length encoding and
    // the block loop are easiest to get wrong.
    assert_eq!(
        sha256(&[b'a'; 1000]),
        "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3"
    );
}

#[test]
fn ucifi_models_match_their_recorded_provenance() {
    let models = manifest();
    assert!(!models.is_empty(), "PROVENANCE.toml lists no models");

    for model in &models {
        let path = models_dir().join(format!("{}.xml", model.object));
        let bytes =
            std::fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
        let digest = sha256(&bytes);
        assert_eq!(
            digest, model.sha256,
            "\n\
             {}.xml does not match its recorded digest.\n\
             expected: {}\n\
             actual:   {}\n\
             If you ran `just ucifi-models`, the file was re-fetched from upstream — note\n\
             that this RESTORES the 3457.xml defect described in PROVENANCE.toml. Review\n\
             the diff, re-apply any documented patch, then update the digest and the\n\
             commit in PROVENANCE.toml in the same change.\n",
            model.object, model.sha256, digest
        );

        // The versions are what reaches the wire: the client advertises the object version
        // in its Register object list, and a server that read a different one would decode
        // the wrong resource set. Checking them separately from the digest means a version
        // change is reported as a version change rather than as an opaque digest mismatch.
        let xml = String::from_utf8(bytes).expect("the DDF files are UTF-8");
        assert_eq!(
            declared(&xml, "ObjectVersion"),
            model.object_version,
            "/{} declares a different object version than PROVENANCE.toml records",
            model.object
        );
        assert_eq!(
            declared(&xml, "LWM2MVersion"),
            model.lwm2m_version,
            "/{} declares a different LwM2M version than PROVENANCE.toml records",
            model.object
        );
        assert_eq!(
            xml.matches("<Item ID=").count(),
            model.resources,
            "/{} has a different number of resources than PROVENANCE.toml records",
            model.object
        );
    }
}

#[test]
fn every_vendored_model_is_listed_in_the_manifest() {
    // A model dropped into the folder without a manifest row would be handed to Leshan and
    // would shape its decoding, with no record of where it came from.
    let listed: Vec<u16> = manifest().iter().map(|model| model.object).collect();
    for entry in std::fs::read_dir(models_dir()).expect("read the models directory") {
        let path = entry.expect("directory entry").path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("xml") {
            continue;
        }
        let stem: u16 = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .and_then(|stem| stem.parse().ok())
            .unwrap_or_else(|| panic!("{} is not named for an object id", path.display()));
        assert!(
            listed.contains(&stem),
            "{} is vendored but absent from PROVENANCE.toml",
            path.display()
        );
    }
}

#[test]
fn the_patched_model_is_the_only_one_that_differs_from_upstream_and_says_so() {
    // The patch is a liability: it is our edit to someone else's evidence. It stays
    // legible by being the only one, and by being asserted rather than remembered.
    let patched: Vec<u16> = manifest()
        .iter()
        .filter(|model| model.patched)
        .map(|model| model.object)
        .collect();
    assert_eq!(
        patched,
        vec![3457],
        "the set of locally patched models changed; document why in PROVENANCE.toml"
    );

    // And the patch does what it claims: the file parses, with every Item inside Resources.
    let xml = std::fs::read_to_string(models_dir().join("3457.xml")).expect("read 3457.xml");
    let (before, after) = xml
        .split_once("</Resources>")
        .expect("3457.xml has a Resources element");
    assert!(
        !after.contains("<Item ID="),
        "3457.xml has Items outside <Resources> again — the upstream defect is back"
    );
    assert_eq!(
        before.matches("<Item ID=").count(),
        21,
        "3457.xml lost or gained a resource"
    );
}
