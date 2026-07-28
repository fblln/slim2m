# slim2m

`slim2m` is an LwM2M 1.1/1.2 client for small devices, written in Rust.

The protocol engine is `no_std`, uses no allocator, performs no I/O, and owns no payload buffers.
Applications provide the buffers and platform services it needs.

> **Status:** pre-alpha. NoSec and DTLS-PSK interoperate with Eclipse Leshan. X.509 transport is
> tested against OpenSSL but is not yet connected to the LwM2M runtime or CLI.

## Crates

| Crate | Runtime | Role |
|---|---|---|
| `slim2m-core` | `no_std`, no allocator | LwM2M and CoAP protocol handling, data model, codecs, and state machines |
| `slim2m-hosted` | `std` | Event loop, transport traits, UDP, optional DTLS, and host integration |
| `slim2m-cli` | `std` | Command-line client |
| `slim2m-uno` | `no_std`, no allocator | Serial frame codec shared by the Uno firmware and host |
| `slim2m-uno-firmware` | `no_std`, no allocator | AVR firmware, built separately for `avr-none` |

`slim2m-core` contains the portable protocol code. It receives bytes, updates protocol state, and
returns work for the caller to perform. It does not depend on sockets, an operating system, an async
executor, or heap allocation.

`slim2m-hosted` uses `std` today and targets Linux-class systems such as the Raspberry Pi. The
planned direction is to make its generic runtime available under `no_std` so it can run on most
microcontrollers without an OS. Socket and DTLS implementations that require an OS will remain
optional host adapters.

Until that work is complete, bare-metal applications use `slim2m-core` with their own transport,
clock, entropy source, storage, and event loop.

## LwM2M coverage

The project targets OMA LwM2M Core 1.2.2 and Transport Bindings 1.2.2.

Implemented areas include:

- Factory, client-initiated, and server-initiated bootstrap
- Register, Update, De-register, version fallback, alternate paths, and Queue Mode
- Read, Discover, Write, Write-Attributes, Execute, Create, and Delete
- Read-Composite and atomic Write-Composite
- Observe, Notify, cancellation, composite observations, notification attributes, and Send
- Access Control and standard objects `/0` through `/7`
- Plain Text, Opaque, CoRE Link, CBOR, LwM2M CBOR, SenML CBOR, SenML JSON, and TLV
- CoAP over UDP, retransmission, duplicate detection, block-wise transfer, and freshness
- NoSec for testing, DTLS-PSK, X.509 transport validation, session renewal, resumption, and DTLS CID
- Selected uCIFI Smart City objects

Remaining work:

- RFC 7250 Raw Public Keys; mbedTLS 4.2 cannot negotiate RPK
- Connecting the X.509 transport to the LwM2M runtime and CLI
- Bootstrap-provisioned certificate storage and Certificate Usage 0, 1, and 3
- SenML-ETCH null deletion and time/unit selectors
- OSCORE and EST
- CoAP over TCP/TLS, SMS, NIDD, LoRaWAN, HTTP, and MQTT transports
- Legacy LwM2M 1.0 interoperability

[CONFORMANCE.md](CONFORMANCE.md) contains the requirement-level status and test evidence.

## RFC coverage

The table covers the parts of each RFC used by the LwM2M client. It is not a claim that slim2m
implements every optional feature in each RFC.

| RFC | Use | Status |
|---|---|---|
| RFC 7252 | CoAP over UDP, message codec, options, response codes, retransmission, ACK/RST, and duplicate detection | Implemented |
| RFC 7641 | Observe, Notify, cancellation, and RST cancellation | Implemented; Notify still needs a changing-resource test against Leshan |
| RFC 7959 | Block1, Block2, SZX negotiation, bounded assembly, and 4.13 recovery | Implemented |
| RFC 8132 | FETCH and iPATCH for Read-Composite and Write-Composite | Implemented |
| RFC 9175 | Echo freshness, nonce expiry, deduplication, and replay rejection | Implemented |
| RFC 6690 | CoRE Link Format for registration and discovery | Implemented |
| RFC 8790 | SenML CBOR and SenML JSON | Implemented; SenML-ETCH is partial |
| RFC 4648 | Base64 encoding of opaque values | Implemented |
| RFC 3986 | Registration query encoding | Implemented |
| RFC 7925 | PSK sizes and `TLS_PSK_WITH_AES_128_CCM_8` | Implemented |
| RFC 7457 | Exclusion of `TLS_PSK_WITH_AES_128_CBC_SHA256` | Implemented |
| RFC 9146 | DTLS Connection ID and source-port migration | Implemented |
| RFC 7250 | Raw Public Keys | Not implemented; unsupported by the DTLS backend |
| RFC 8323 | CoAP over TCP | Not implemented |
| RFC 8613 | OSCORE | Not implemented |

The hosted path is tested against Eclipse Leshan and OpenSSL. The core is cross-built for Cortex-M,
and the serial codec and firmware are built for AVR.

## Quick start

```bash
just check  # full test and cross-build gate
just demo   # run a registration and read round trip against Leshan
just run    # keep a client connected to local Leshan
```

`just demo` downloads the Leshan demo server locally. No account is required. Run `just` to list
the other commands.

The core can be built directly for a host or Cortex-M:

```bash
cargo build -p slim2m-core --no-default-features
cargo build -p slim2m-core --no-default-features --target thumbv7em-none-eabihf
```

## Design constraints

- `slim2m-core` remains `no_std` and allocation-free.
- The core performs no I/O and owns no payload buffers.
- Applications choose and own their buffer storage.
- Platform code stays outside the protocol engine.
- Unsupported operations return an error instead of reporting success.

See [ARCHITECTURE.md](ARCHITECTURE.md) for the design record and [CONFORMANCE.md](CONFORMANCE.md) for
protocol status.

## Licence

Dual-licensed under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT).
