# slim2m task runner. `just` on its own lists everything.
#
# Only recipes that earn their place: these are the commands that actually got run
# repeatedly while building this, not a wrapper around every cargo subcommand.

set shell := ["bash", "-uc"]

leshan_jar  := "target/leshan-demo-server.jar"
leshan_url  := "https://download.eclipse.org/leshan/2.x/lastSuccessfulBuild/artifact/leshan-demo-server.jar"
endpoint    := env_var_or_default("ENDPOINT", "urn:slim2m:dev")
server      := env_var_or_default("SERVER", "coaps://127.0.0.1:5684")
psk_id      := env_var_or_default("PSK_IDENTITY", "")
psk_key     := env_var_or_default("PSK_KEY", "")
embedded    := "thumbv7em-none-eabihf"
# AVR is a Tier 3 target. rustc replaced the per-MCU triples (`avr-unknown-gnu-atmega328`,
# which task-074 and task-082 still name) with one `avr-none` target that picks the device
# through -C target-cpu. Same silicon, different spelling.
avr         := "avr-none"
avr_mcu     := "atmega328p"
# Floating locally so a developer with any nightly can build; CI pins an exact one,
# because a Tier 3 backend is allowed to break and that should be a scheduled bump
# rather than a red main. Override with AVR_NIGHTLY to reproduce CI exactly.
avr_nightly := env_var_or_default("AVR_NIGHTLY", "nightly")

_default:
    @just --list --unsorted

# ---------------------------------------------------------------- the gate

# Everything CI checks. Run before committing.
check: fmt-check test lint doc embedded uno-build dtls-check
    @echo "✓ all gates clean"

# Unit and integration tests across the workspace.
test:
    cargo test --workspace --features slim2m-hosted/nosec

# One test or module by name: `just test-one endpoint`
test-one pattern:
    cargo test --workspace --features slim2m-hosted/nosec {{pattern}} -- --nocapture

# --all-features is not optional: 73 of the 75 cfg(feature = "cbor") sites live in
# endpoint.rs, and without it the gate never lints a third of that file.
lint:
    cargo clippy --workspace --all-targets --all-features -- -D warnings

fmt:
    cargo fmt --all

fmt-check:
    cargo fmt --all --check

doc:
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps

# The feature is optional because it needs a C compiler, but release validation must
# exercise the real PSK and X.509 handshakes that replace NoSec in deployments.
dtls-check:
    cargo test --manifest-path crates/slim2m-mbedtls/Cargo.toml
    cargo clippy --manifest-path crates/slim2m-mbedtls/Cargo.toml --all-targets -- -D warnings
    cargo test -p slim2m-hosted --features dtls

# Open the rendered API docs.
doc-open:
    cargo doc --workspace --no-deps --open

# Mutation testing over the deterministic core. Scope and exclusions are in
# `.cargo/mutants.toml`, with a reason for each.
#
# What it answers that `just test` cannot: not "was this line executed" but "would any
# test have noticed if it were wrong". Every surviving mutant is either a missing
# assertion or code that no longer needs to exist — both worth knowing.
#
# It is inherently heavy — one build and one test run per mutant — so three things keep
# it bearable, in order of how much they save:
#
#   1. `--jobs`. cargo-mutants defaults to *one* job. Filling the machine measured
#      197 s -> 73 s on one module here, and it is pure wall-clock: the work is
#      embarrassingly parallel. Half the cores, because each job runs its own rustc,
#      which is itself threaded.
#   2. A narrow feature set (in the config, not here): the examined modules do not need
#      bootstrap, observe, send or fota, and every unnecessary feature is extra code to
#      compile and extra tests to run *for every mutant*.
#   3. Scope. `mutants-file` is the one to use while writing tests; the full sweep is for
#      CI and for before a release, not for the edit loop.
[doc("Mutation-test the deterministic core: which code could be wrong unnoticed")]
mutants *args:
    #!/usr/bin/env bash
    set -euo pipefail
    command -v cargo-mutants >/dev/null || {
        echo "need cargo-mutants: cargo install cargo-mutants --version 25.0.1 --locked"
        exit 1
    }
    jobs="$(( $(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4) / 2 ))"
    cargo mutants -p slim2m-core --jobs "${jobs:-2}" {{args}}

# One module, and no baseline run: the tight loop while writing tests. `just test` has
# already proved the tree is green, and re-proving it per invocation is a whole extra
# build and test run for nothing.
#
#     just mutants-file crates/slim2m-core/src/astro.rs
[doc("Mutation-test one file, skipping the baseline — the edit loop")]
mutants-file file:
    @just mutants --baseline skip --file '{{file}}'

# The acceptance gate. Fails when a mutant survives that is not in the known-survivor
# list, so a new hole cannot be introduced quietly — and an entry that stops surviving
# is also flagged, because a stale exemption hides the test that would have caught it.
#
# Scoped to the modules that are actually clean (see `.cargo/mutants.toml`); the rest of
# the deterministic core is `mutants-sweep`, below.
[doc("Fail if any unknown mutant survives in the enforced scope")]
mutants-check:
    ./scripts/check-mutants.sh

# The wider deterministic core, reported rather than enforced. Slow — this is the weekly
# CI job and the before-a-release check, not something to run while editing. Its surviving
# mutants are tracked as task-111.
[doc("Survey the whole deterministic core, without enforcing it")]
mutants-sweep:
    @just mutants \
        --file 'crates/slim2m-core/src/path.rs' \
        --file 'crates/slim2m-core/src/attr.rs' \
        --file 'crates/slim2m-core/src/response.rs' \
        --file 'crates/slim2m-core/src/format.rs' \
        --file 'crates/slim2m-core/src/exec.rs' \
        --file 'crates/slim2m-core/src/link.rs' \
        --file 'crates/slim2m-core/src/tlv.rs' \
        --file 'crates/slim2m-core/src/blockwise.rs'

[doc("Run bounded libFuzzer campaigns for all attacker-controlled decoders")]
fuzz:
    #!/usr/bin/env bash
    set -euo pipefail
    command -v cargo-fuzz >/dev/null || {
        echo "need cargo-fuzz: cargo +nightly install cargo-fuzz --version 0.13.2 --locked"
        exit 1
    }
    for target in path coap senml_cbor senml_json lwm2m_cbor tlv core_link; do
        cargo +nightly fuzz run "$target" -- -runs=10000 -max_len=4096
    done

[doc("Print Cortex-M RAM layouts used by the worked 2 kB accounting")]
ram:
    cargo +nightly rustc --manifest-path tools/ram-probe/Cargo.toml --release \
        --target {{embedded}} --lib -- \
        -C opt-level=z -C codegen-units=1 --emit=obj -Z print-type-sizes

[doc("Link and measure the three Cortex-M flash profiles")]
flash:
    #!/usr/bin/env bash
    set -euo pipefail
    llvm_size="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-size"
    test -x "$llvm_size" || {
        echo "need llvm-tools: rustup component add llvm-tools"
        exit 1
    }
    for profile in minimal common full; do
        if [ "$profile" = minimal ]; then
            CARGO_TARGET_DIR="target/flash-$profile" cargo build --offline \
                --manifest-path tools/flash-probe/Cargo.toml --release \
                --target {{embedded}}
        else
            CARGO_TARGET_DIR="target/flash-$profile" cargo build --offline \
                --manifest-path tools/flash-probe/Cargo.toml --release \
                --target {{embedded}} --features "$profile"
        fi
        bytes="$("$llvm_size" -A \
            "target/flash-$profile/{{embedded}}/release/slim2m-flash-probe" \
            | awk '$1 == ".text" { print $2 }')"
        printf '%-8s %6s bytes (.text + .rodata)\n' "$profile" "$bytes"
    done

# The point of the whole exercise. This is what fails the moment someone reaches
# for std::collections, which is why it is part of `just check` and not optional.
[doc("Cross-build the core for bare metal: no std, no allocator, no dependencies")]
embedded:
    rustup target list --installed | grep -q {{embedded}} || rustup target add {{embedded}}
    cargo build -p slim2m-core --no-default-features --target {{embedded}}
    cargo build -p slim2m-core --target {{embedded}} \
        --features bootstrap,observe,send,fota,cbor,json,objects
    cargo build -p slim2m-uno --target {{embedded}}
    @echo "✓ no_std, no alloc, no deps"

# ---------------------------------------------------------------- the Uno

# The real target for slim2m-uno, replacing the thumbv7em proxy above: if the frame codec
# ever stops fitting an 8-bit AVR, this is what says so rather than a Cortex-M build that
# has 32-bit registers and a different calling convention (task-082).
[doc("Build the Arduino Uno firmware for AVR. Needs a nightly and -Z build-std")]
uno-build:
    #!/usr/bin/env bash
    set -euo pipefail
    rustup toolchain list | grep -q '^{{avr_nightly}}' || {
        echo "need a nightly: rustup toolchain install {{avr_nightly}}"
        exit 1
    }
    rustup component list --toolchain {{avr_nightly}} | grep -q '^rust-src (installed)' || {
        echo "need rust-src: rustup component add rust-src --toolchain {{avr_nightly}}"
        exit 1
    }
    cd crates/slim2m-uno-firmware
    RUSTFLAGS="-C target-cpu={{avr_mcu}}" cargo +{{avr_nightly}} build --release \
        --target {{avr}} -Z build-std=core

# Flash size, against the 32 kB the ATmega328P has minus the bootloader's 512 B.
[doc("Report the Uno firmware's flash and RAM footprint")]
uno-size: uno-build
    #!/usr/bin/env bash
    set -euo pipefail
    elf=crates/slim2m-uno-firmware/target/{{avr}}/release/slim2m-uno-firmware.elf
    if command -v avr-size >/dev/null; then avr-size "$elf"; else
        "$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/llvm-size" "$elf"
    fi

[doc("Flash the Uno over its bootloader. PORT=/dev/ttyUSB0")]
uno-flash port=env_var_or_default("PORT", "/dev/ttyACM0"): uno-build
    #!/usr/bin/env bash
    set -euo pipefail
    command -v avr-objcopy >/dev/null || { echo "need avr-gcc: brew install avr-gcc"; exit 1; }
    command -v avrdude >/dev/null || { echo "need avrdude: brew install avrdude"; exit 1; }
    elf=crates/slim2m-uno-firmware/target/{{avr}}/release/slim2m-uno-firmware.elf
    avr-objcopy -O ihex -R .eeprom "$elf" target/slim2m-uno-firmware.hex
    # The Uno's stock bootloader is optiboot at 115200, regardless of the sketch's baud.
    avrdude -c arduino -p m328p -P {{port}} -b 115200 -U flash:w:target/slim2m-uno-firmware.hex:i

# ---------------------------------------------------------------- real server
#
# Tier 1 of the testing policy (AGENTS.md). Anything with wire meaning belongs here.

# Fetch the Leshan demo server if it is not already there.
leshan-fetch:
    #!/usr/bin/env bash
    set -euo pipefail
    if [ -f {{leshan_jar}} ]; then echo "already have {{leshan_jar}}"; exit 0; fi
    mkdir -p "$(dirname {{leshan_jar}})"
    echo "downloading Leshan (~17 MB)"
    curl -fL --progress-bar {{leshan_url}} -o {{leshan_jar}}

# Leshan also advertises 5684 (DTLS), 5685 (java-coap) and coap+tcp on 5683.
# The one we want is CoAP over UDP on 5683 — check the log line that says so.
[doc("Run Leshan in the foreground. Web UI :8080, CoAP over UDP :5683")]
leshan: leshan-fetch
    java -jar {{leshan_jar}}

# Start Leshan in the background and wait for it to be listening.
leshan-bg: leshan-fetch
    #!/usr/bin/env bash
    set -euo pipefail
    if pgrep -f leshan-demo-server >/dev/null; then echo "already running"; exit 0; fi
    java -jar {{leshan_jar}} >target/leshan.log 2>&1 &
    for _ in $(seq 1 60); do
        grep -q "Web server started" target/leshan.log 2>/dev/null && break
        sleep 1
    done
    grep -q "Web server started" target/leshan.log || { echo "Leshan did not start; see target/leshan.log"; exit 1; }
    echo "Leshan up — http://localhost:8080, CoAP udp/5683"

leshan-stop:
    -pkill -f leshan-demo-server && echo "stopped" || echo "not running"

leshan-log:
    tail -f target/leshan.log

# Register against Leshan and exit. The end-to-end smoke test.
smoke: leshan-fetch
    cargo test -p slim2m-hosted --features nosec --test leshan -- --nocapture

# Re-fetch the uCIFI object definitions Leshan needs to type-check the 3400-range objects.
# Read tests/ucifi-models/README.md first: the published 3457.xml does not parse, and this
# recipe restores that defect.
ucifi-models:
    #!/usr/bin/env bash
    set -euo pipefail
    cd crates/slim2m-hosted/tests/ucifi-models
    for id in 3416 3417 3452 3453 3454 3457; do
        curl -fsSL "https://raw.githubusercontent.com/OpenMobileAlliance/lwm2m-registry/prod/$id.xml" \
            -o "$id.xml"
        python3 -c "import sys,xml.etree.ElementTree as E; E.parse(sys.argv[1])" "$id.xml" \
            || echo "WARNING: $id.xml does not parse; see README.md"
    done

# Run the client and leave it registered. Ctrl-D to de-register and exit.
run:
    @test -n "{{psk_id}}" -a -n "{{psk_key}}" || { echo "set PSK_IDENTITY and PSK_KEY"; exit 2; }
    cargo run -p slim2m-cli -- --server {{server}} --endpoint {{endpoint}} \
        --psk-identity "{{psk_id}}" --psk-key "{{psk_key}}"

# Run it in the background so the read/clients recipes have something to talk to.
run-bg:
    #!/usr/bin/env bash
    set -euo pipefail
    test -n "{{psk_id}}" -a -n "{{psk_key}}" || { echo "set PSK_IDENTITY and PSK_KEY"; exit 2; }
    cargo build -p slim2m-cli
    ./target/debug/slim2m --server {{server}} --endpoint {{endpoint}} --lifetime 300 \
        --psk-identity "{{psk_id}}" --psk-key "{{psk_key}}" \
        >target/client.log 2>&1 </dev/null &
    for _ in $(seq 1 20); do
        grep -q registered target/client.log 2>/dev/null && break
        sleep 0.5
    done
    grep -q registered target/client.log || { echo "did not register; see target/client.log"; exit 1; }
    echo "registered as {{endpoint}}"

client-stop:
    -pkill -f "target/debug/slim2m " && echo "stopped" || echo "not running"

# What Leshan thinks is registered — the oracle, per the testing policy.
clients:
    @curl -s http://localhost:8080/api/clients | python3 -m json.tool 2>/dev/null \
        || echo "no answer from Leshan on :8080"

# The URL takes the RAW endpoint name. Percent-encoding it gives Jetty's
# "Ambiguous URI path encoding" 400 — see HANDOFF.md.
[doc("Read a resource through Leshan's decoder rather than ours: `just read 3/0/0`")]
read path:
    @curl -s "http://localhost:8080/api/clients/{{endpoint}}/{{path}}" | python3 -m json.tool 2>/dev/null \
        || echo "no answer — is a client registered? try: just run-bg"

# Full round trip from nothing: server up, client registered, a few reads, teardown.
demo: leshan-fetch
    cargo test -p slim2m-hosted --features nosec --test leshan -- --nocapture

# ---------------------------------------------------------------- project

# What is unblocked right now, per the dependency graph.
next:
    @backlog sequence list | head -30

board:
    @backlog board

# Regenerate the normative-requirement inventories from your own copies of the specs.
spec:
    #!/usr/bin/env bash
    # Outputs are gitignored: the spec text is copyright OMA. See CONFORMANCE.md §0.
    set -euo pipefail
    command -v pdftotext >/dev/null || { echo "need poppler: brew install poppler"; exit 1; }
    for doc in Core Transport; do
        pdf=spec/OMA-TS-LightweightM2M_${doc}-V1_2_2-20240613-A.pdf
        [ -f "$pdf" ] || { echo "missing $pdf"; exit 1; }
        python3 tools/extract-requirements.py "$pdf" --out "spec/requirements-${doc,,}" | tail -3
        pdftotext -layout "$pdf" "spec/${doc,,}.txt"
    done

# Remove build output, the Leshan jar and its logs.
clean:
    cargo clean
    rm -f target/leshan.log target/client.log
