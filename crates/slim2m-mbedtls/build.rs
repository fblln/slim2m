//! Build the checksum-pinned official mbedTLS release and its narrow C shim.

use std::env;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

use bzip2::read::BzDecoder;
use sha2::{Digest, Sha256};

const ARCHIVE: &str = "vendor/mbedtls-4.2.0.tar.bz2";
const SHA256: &str = "2bed9d713b4668f76553b097e72b8aa30bc8f112a940d7ae228d524bbde6ffea";

fn verify_archive(path: &Path) {
    let mut file = File::open(path).expect("open vendored mbedTLS archive");
    let mut hash = Sha256::new();
    io::copy(&mut file, &mut hash).expect("hash vendored mbedTLS archive");
    assert_eq!(
        format!("{:x}", hash.finalize()),
        SHA256,
        "vendored mbedTLS archive checksum mismatch"
    );
}

fn unpack_archive(archive: &Path, source: &Path) {
    let marker = source.join(".slim2m-unpacked");
    if marker.exists() {
        return;
    }
    if source.exists() {
        fs::remove_dir_all(source).expect("remove incomplete mbedTLS source tree");
    }
    fs::create_dir_all(source).expect("create mbedTLS source directory");
    let decoder = BzDecoder::new(File::open(archive).expect("open mbedTLS archive"));
    let mut tar = tar::Archive::new(decoder);
    for entry in tar.entries().expect("read mbedTLS archive") {
        let mut entry = entry.expect("read mbedTLS archive entry");
        let path = entry.path().expect("read mbedTLS archive path");
        let relative: PathBuf = path.components().skip(1).collect();
        if relative.as_os_str().is_empty() {
            continue;
        }
        entry
            .unpack_in(source)
            .expect("unpack mbedTLS archive entry");
    }
    fs::write(marker, SHA256).expect("write mbedTLS unpack marker");
}

fn main() {
    println!("cargo:rerun-if-changed={ARCHIVE}");
    println!("cargo:rerun-if-changed=src/shim.c");

    let manifest = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let archive = manifest.join(ARCHIVE);
    verify_archive(&archive);

    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let source = out.join("mbedtls-4.2.0");
    unpack_archive(&archive, &source);

    let destination = cmake::Config::new(source.join("mbedtls-4.2.0"))
        .define("ENABLE_PROGRAMS", "OFF")
        .define("ENABLE_TESTING", "OFF")
        .define("CMAKE_BUILD_TYPE", "Release")
        .build_target("install")
        .build();

    cc::Build::new()
        .file("src/shim.c")
        .include(destination.join("include"))
        .warnings(true)
        .extra_warnings(true)
        .compile("slim2m_mbedtls_shim");

    println!(
        "cargo:rustc-link-search=native={}",
        destination.join("lib").display()
    );
    println!("cargo:rustc-link-lib=static=mbedtls");
    println!("cargo:rustc-link-lib=static=mbedx509");
    println!("cargo:rustc-link-lib=static=tfpsacrypto");
}
