#![cfg(feature = "dtls")]
//! Live mutual-X.509 DTLS tests against OpenSSL.

use std::fs;
use std::net::UdpSocket;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use slim2m_hosted::{
    DtlsCertificateTransport, DtlsConnectError, TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8,
};

const SERVER_EXTENSIONS: &str = "subjectAltName=DNS:localhost\n\
                                 basicConstraints=critical,CA:FALSE\n\
                                 keyUsage=critical,digitalSignature\n\
                                 extendedKeyUsage=serverAuth\n";
const CLIENT_EXTENSIONS: &str = "basicConstraints=critical,CA:FALSE\n\
                                 keyUsage=critical,digitalSignature\n\
                                 extendedKeyUsage=clientAuth\n";
static FIXTURE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    dir: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

impl Fixture {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sequence = FIXTURE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "slim2m-dtls-cert-{}-{nonce}-{sequence}",
            std::process::id()
        ));
        fs::create_dir(&dir).unwrap();
        let fixture = Self { dir };
        fixture.openssl(&[
            "ecparam",
            "-name",
            "prime256v1",
            "-genkey",
            "-noout",
            "-out",
            "ca.key",
        ]);
        fixture.openssl(&[
            "req",
            "-new",
            "-x509",
            "-key",
            "ca.key",
            "-subj",
            "/CN=slim2m-test-ca",
            "-days",
            "2",
            "-out",
            "ca.pem",
        ]);
        fixture.issue("server", "/CN=localhost", SERVER_EXTENSIONS, None);
        fixture.issue("client", "/CN=slim2m-client", CLIENT_EXTENSIONS, None);
        fixture.openssl(&[
            "x509",
            "-in",
            "client.pem",
            "-outform",
            "DER",
            "-out",
            "client.der",
        ]);
        fixture.openssl(&[
            "pkcs8",
            "-topk8",
            "-nocrypt",
            "-in",
            "client.key",
            "-outform",
            "DER",
            "-out",
            "client-key.der",
        ]);
        fixture.openssl(&["x509", "-in", "ca.pem", "-outform", "DER", "-out", "ca.der"]);
        fixture
    }

    fn issue(&self, name: &str, subject: &str, extension: &str, validity: Option<(&str, &str)>) {
        self.openssl(&[
            "ecparam",
            "-name",
            "prime256v1",
            "-genkey",
            "-noout",
            "-out",
            &format!("{name}.key"),
        ]);
        self.openssl(&[
            "req",
            "-new",
            "-key",
            &format!("{name}.key"),
            "-subj",
            subject,
            "-out",
            &format!("{name}.csr"),
        ]);
        let mut args = vec![
            "x509".to_owned(),
            "-req".to_owned(),
            "-in".to_owned(),
            format!("{name}.csr"),
            "-CA".to_owned(),
            "ca.pem".to_owned(),
            "-CAkey".to_owned(),
            "ca.key".to_owned(),
            "-CAcreateserial".to_owned(),
            "-out".to_owned(),
            format!("{name}.pem"),
            "-extfile".to_owned(),
            "/dev/stdin".to_owned(),
        ];
        if let Some((not_before, not_after)) = validity {
            args.extend([
                "-not_before".to_owned(),
                not_before.to_owned(),
                "-not_after".to_owned(),
                not_after.to_owned(),
            ]);
        } else {
            args.extend(["-days".to_owned(), "2".to_owned()]);
        }
        let mut child = Command::new("openssl")
            .args(&args)
            .current_dir(&self.dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        use std::io::Write;
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(extension.as_bytes())
            .unwrap();
        assert!(child.wait().unwrap().success());
    }

    fn openssl(&self, args: &[&str]) {
        assert!(Command::new("openssl")
            .args(args)
            .current_dir(&self.dir)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .success());
    }

    fn bytes(&self, name: &str) -> Vec<u8> {
        fs::read(self.dir.join(name)).unwrap()
    }
}

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Server {
    /// Block until OpenSSL actually holds the UDP port.
    ///
    /// This replaced a fixed 100 ms sleep. A sleep encodes a guess about how fast a
    /// process starts, and the guess is wrong on a loaded CI runner in the direction that
    /// matters: the handshake that follows fails, and reads as a client defect rather than
    /// as a harness one.
    ///
    /// The readiness signal is the port itself. `s_server` binds without `SO_REUSEADDR`,
    /// so once it is listening our probe bind fails — a failure to bind is the proof that
    /// something else succeeded.
    fn wait_until_listening(&mut self, port: u16) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            assert!(
                self.0.try_wait().expect("inspect OpenSSL").is_none(),
                "OpenSSL exited before it began listening on {port}"
            );
            if UdpSocket::bind(("127.0.0.1", port)).is_err() {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "OpenSSL did not bind {port} within 10 s"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn spawn(fixture: &Fixture, port: u16, certificate: &str, private_key: &str) -> Self {
        let child = Command::new("openssl")
            .args([
                "s_server",
                "-dtls1_2",
                "-accept",
                &format!("127.0.0.1:{port}"),
                "-cert",
                certificate,
                "-key",
                private_key,
                "-CAfile",
                "ca.pem",
                "-Verify",
                "1",
                "-cipher",
                // OpenSSL's default policy rejects CCM_8's 64-bit authentication
                // tag even though this is LwM2M's mandatory certificate suite.
                "ECDHE-ECDSA-AES128-CCM8:@SECLEVEL=0",
                "-quiet",
            ])
            .current_dir(&fixture.dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut server = Self(child);
        server.wait_until_listening(port);
        server
    }
}

fn free_port() -> u16 {
    let probe = UdpSocket::bind("127.0.0.1:0").unwrap();
    probe.local_addr().unwrap().port()
}

fn connect(
    fixture: &Fixture,
    port: u16,
    server_name: &str,
    trusted_ca: &[u8],
) -> Result<DtlsCertificateTransport, DtlsConnectError> {
    connect_with_credentials(
        fixture,
        port,
        server_name,
        "client.pem",
        "client.key",
        trusted_ca,
    )
}

fn connect_with_credentials(
    fixture: &Fixture,
    port: u16,
    server_name: &str,
    client_certificate: &str,
    private_key: &str,
    trusted_ca: &[u8],
) -> Result<DtlsCertificateTransport, DtlsConnectError> {
    DtlsCertificateTransport::connect(
        ("127.0.0.1", port),
        server_name,
        &fixture.bytes(client_certificate),
        &fixture.bytes(private_key),
        trusted_ca,
        Duration::from_millis(50),
    )
}

fn assert_prompt_handshake_failure(result: Result<DtlsCertificateTransport, DtlsConnectError>) {
    assert!(matches!(result, Err(DtlsConnectError::HandshakeFailed)));
}

#[test]
fn certificate_handshake_validates_both_chains_and_negotiates_required_suite() {
    let fixture = Fixture::new();
    let port = free_port();
    let _server = Server::spawn(&fixture, port, "server.pem", "server.key");
    let ca = fixture.bytes("ca.pem");
    let transport = connect(&fixture, port, "localhost", &ca).unwrap();
    assert_eq!(
        transport.negotiated_ciphersuite().unwrap(),
        TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8
    );

    let der_port = free_port();
    let _der_server = Server::spawn(&fixture, der_port, "server.pem", "server.key");
    let der_transport = connect_with_credentials(
        &fixture,
        der_port,
        "localhost",
        "client.der",
        "client-key.der",
        &fixture.bytes("ca.der"),
    )
    .unwrap();
    assert_eq!(
        der_transport.negotiated_ciphersuite().unwrap(),
        TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8
    );
}

#[test]
fn certificate_handshake_rejects_a_chain_outside_the_provisioned_trust_anchor() {
    let fixture = Fixture::new();
    let unrelated = Fixture::new();
    let port = free_port();
    let _server = Server::spawn(&fixture, port, "server.pem", "server.key");
    let started = Instant::now();
    assert_prompt_handshake_failure(connect(
        &fixture,
        port,
        "localhost",
        &unrelated.bytes("ca.pem"),
    ));
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[test]
fn certificate_handshake_rejects_a_mismatched_reference_identifier() {
    let fixture = Fixture::new();
    let port = free_port();
    let _server = Server::spawn(&fixture, port, "server.pem", "server.key");
    let started = Instant::now();
    assert_prompt_handshake_failure(connect(
        &fixture,
        port,
        "not-localhost.example",
        &fixture.bytes("ca.pem"),
    ));
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[test]
fn certificate_handshake_rejects_an_expired_server_certificate() {
    let fixture = Fixture::new();
    fixture.issue(
        "expired-server",
        "/CN=localhost",
        SERVER_EXTENSIONS,
        Some(("20000101000000Z", "20000102000000Z")),
    );
    let port = free_port();
    let _server = Server::spawn(&fixture, port, "expired-server.pem", "expired-server.key");
    let started = Instant::now();
    assert_prompt_handshake_failure(connect(
        &fixture,
        port,
        "localhost",
        &fixture.bytes("ca.pem"),
    ));
    assert!(started.elapsed() < Duration::from_secs(2));
}
