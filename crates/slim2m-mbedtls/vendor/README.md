# Vendored mbedTLS release

`mbedtls-4.2.0.tar.bz2` is the official release archive published by the
Mbed TLS project:

- source: <https://github.com/Mbed-TLS/mbedtls/releases/tag/mbedtls-4.2.0>
- SHA-256: `2bed9d713b4668f76553b097e72b8aa30bc8f112a940d7ae228d524bbde6ffea`
- upstream license: Apache License 2.0

The archive is retained rather than downloaded by `build.rs` so DTLS builds are
reproducible and do not require network access. The build script verifies the
published checksum before extracting it.
