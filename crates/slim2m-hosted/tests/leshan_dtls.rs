//! Tier-1 DTLS-PSK integration test against Eclipse Leshan.

#![cfg(feature = "dtls")]

mod harness;

use std::time::{Duration, Instant};

use harness::Leshan;
use slim2m_core::endpoint::Endpoint;
use slim2m_core::machine::{Client, Input, Policy, State};
use slim2m_core::objects::{Device, FactoryPskAccount, PskCredentials};
use slim2m_core::{Object, ServerId};
use slim2m_hosted::{
    DtlsConnectError, DtlsPskTransport, DtlsSessionState, FileStorage, Runtime, SystemClock,
    UrandomRng, TLS_PSK_WITH_AES_128_CCM_8,
};

const ENDPOINT: &str = "urn:slim2m:leshan-dtls";

/// `LightweightM2M-1.1-int-401` — UDP Channel Security, Pre-shared Key Mode.
///
/// The case's own scope is "the client registers over a DTLS-PSK channel"; everything
/// after the De-register assertion — CID migration, session renewal, the rejected key —
/// is ours, not the ETS's. `CONFORMANCE.md` §10 maps this file to that ID.
#[test]
fn int_401_udp_channel_security_pre_shared_key_mode() {
    if harness::skipped() {
        eprintln!("SLIM2M_SKIP_LESHAN=1: explicitly skipping the real DTLS server tier");
        return;
    }

    // Ephemeral ports here too. This file used to bind 18080/15683/15684 and was the last
    // place that could race a local listener — the failure mode the NoSec tier already
    // hit, where an unrelated process made the readiness check pass early.
    let leshan = Leshan::named("dtls")
        .isolated_work_dir()
        .args(["-cid", "6"])
        .start();
    let coaps = leshan.coaps().to_string();
    let identity = [b'i'; 128];
    let key = [0x5au8; 64];
    let identity_text = core::str::from_utf8(&identity).unwrap();
    let key_hex = key
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    leshan.provision_psk(ENDPOINT, identity_text, &key_hex);

    let wrong_key = [0xa5u8; 64];
    let wrong_credentials = PskCredentials::new(&identity, &wrong_key).unwrap();
    let failed_at = Instant::now();
    assert!(matches!(
        DtlsPskTransport::connect(&coaps, &wrong_credentials, Duration::from_millis(100)),
        Err(DtlsConnectError::HandshakeFailed)
    ));
    assert!(
        failed_at.elapsed() < Duration::from_secs(15),
        "a rejected handshake must terminate at its handshake deadline rather than \
         enter the runtime retry loop"
    );

    let provisioned = FactoryPskAccount::new(
        &format!("coaps://{coaps}"),
        1,
        120,
        PskCredentials::new(&identity, &key).expect("maximum credential sizes are valid"),
    )
    .expect("valid factory account");
    let mut storage = FileStorage::new(
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/dtls-factory-storage"),
    )
    .expect("open factory storage");
    provisioned
        .store(&mut storage, 0)
        .expect("persist factory account through Storage");
    let account =
        FactoryPskAccount::load(&storage, 0).expect("load factory account through Storage");
    let server_id = ServerId::new(1).unwrap();
    let mut security = account.security();
    let mut server = account.server();
    let mut device = Device::new("slim2m", "reference", "dtls-0001");
    let mut objects: [&mut dyn Object; 3] = [&mut security, &mut server, &mut device];
    let client: Client<'_, '_, 1, 8> = Client::new(
        &mut objects,
        Policy {
            lifetime_s: account.lifetime_s(),
            ..Policy::default()
        },
    );
    let mut endpoint: Endpoint<'_, '_, 1, 8> = Endpoint::new(client, ENDPOINT);
    endpoint.add_server(server_id).unwrap();
    let transport = DtlsPskTransport::connect_with_cid(
        &coaps,
        account.credentials(),
        Duration::from_millis(100),
        b"client",
    )
    .expect("complete CID-enabled DTLS-PSK handshake with Leshan");
    assert_eq!(
        transport.negotiated_ciphersuite().unwrap(),
        TLS_PSK_WITH_AES_128_CCM_8
    );
    let mut runtime: Runtime<'_, '_, _, _, _, 1024> = Runtime::new(
        endpoint,
        transport,
        UrandomRng::new().unwrap(),
        SystemClock::new(),
        server_id,
    );

    runtime.drive(Input::Start).unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    while runtime.state() != Some(State::Registered) {
        assert!(Instant::now() < deadline, "DTLS client did not register");
        runtime.step().unwrap();
    }
    assert!(
        leshan.is_registered(ENDPOINT),
        "the secure registration is absent: {}",
        leshan.registrations()
    );

    let peer_cid = runtime
        .transport_mut()
        .negotiated_peer_cid()
        .expect("query negotiated RFC 9146 state")
        .expect("Leshan must negotiate the offered CID");
    assert_eq!(peer_cid.len(), 6);
    runtime
        .transport_mut()
        .rebind()
        .expect("replace the UDP socket without a DTLS handshake");
    runtime.drive(Input::QueueAwake).unwrap();
    let rebind_deadline = Instant::now() + Duration::from_secs(10);
    while runtime.state() != Some(State::Registered) {
        assert!(
            Instant::now() < rebind_deadline,
            "registration update did not survive the source-port change"
        );
        runtime.step().unwrap();
    }
    assert!(
        leshan.is_registered(ENDPOINT),
        "the registration did not survive the CID source-port change: {}",
        leshan.registrations()
    );

    runtime
        .transport_mut()
        .renew(Duration::from_millis(100))
        .expect("renew DTLS session on the existing transport");
    assert_eq!(
        runtime.transport_mut().session_state(),
        DtlsSessionState::Established
    );
    assert_eq!(
        runtime.state(),
        Some(State::Registered),
        "DTLS renewal must not restart the LwM2M registration"
    );

    runtime.drive(Input::Stop).unwrap();
    for _ in 0..20 {
        runtime.step().unwrap();
        if runtime.state() == Some(State::Stopped) {
            return;
        }
    }
    panic!("Leshan did not acknowledge secure De-register");
}
