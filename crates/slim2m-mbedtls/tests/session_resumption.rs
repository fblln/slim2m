//! Live TLS 1.2 PSK session-resumption interoperability with OpenSSL.

use std::fs;
use std::net::UdpSocket;
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use slim2m_mbedtls::{Client, ConnectOptions};

static TEST_SEQUENCE: AtomicU64 = AtomicU64::new(0);

struct Server {
    child: Child,
    _stdin: ChildStdin,
    log: PathBuf,
    dir: PathBuf,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if !std::thread::panicking() {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
}

impl Server {
    fn start(port: u16, identity: &str, key_hex: &str) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sequence = TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "slim2m-dtls-resume-{}-{nonce}-{sequence}",
            std::process::id()
        ));
        fs::create_dir(&dir).unwrap();
        let log = dir.join("openssl.log");
        let stdout = fs::File::create(&log).unwrap();
        let stderr = stdout.try_clone().unwrap();
        let mut child = Command::new("openssl")
            .args([
                "s_server",
                "-dtls1_2",
                "-accept",
                &format!("127.0.0.1:{port}"),
                "-nocert",
                "-psk_identity",
                identity,
                "-psk",
                key_hex,
                "-cipher",
                "PSK-AES128-CCM8:@SECLEVEL=0",
                "-state",
                "-msg",
                "-ign_eof",
                "-naccept",
                "2",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr))
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let mut server = Self {
            child,
            _stdin: stdin,
            log,
            dir,
        };
        // Wait for the port rather than sleeping a fixed 100 ms. `s_server` binds without
        // SO_REUSEADDR, so a probe bind that *fails* is the proof it is listening — and a
        // sleep sized to be safe on a loaded runner is dead time on every other run.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            assert!(
                server.child.try_wait().unwrap().is_none(),
                "OpenSSL exited before it began listening on {port}"
            );
            if UdpSocket::bind(("127.0.0.1", port)).is_err() {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "OpenSSL did not bind {port} within 10 s"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        server
    }

    fn finish(mut self) -> String {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while self.child.try_wait().unwrap().is_none() {
            assert!(
                std::time::Instant::now() < deadline,
                "OpenSSL did not finish two handshakes"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        fs::read_to_string(&self.log).unwrap()
    }
}

fn free_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[test]
fn serialized_session_makes_the_second_connection_an_abbreviated_handshake() {
    let port = free_port();
    let identity = b"slim2m-resume";
    let key = [0x5a; 32];
    let key_hex = key
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let server = Server::start(port, core::str::from_utf8(identity).unwrap(), &key_hex);

    let mut first = Client::connect_psk(
        "127.0.0.1",
        port,
        identity,
        &key,
        ConnectOptions {
            read_timeout_ms: 100,
            ..ConnectOptions::default()
        },
    )
    .unwrap();
    let required = first.session_size().unwrap();
    let mut session = vec![0; required];
    let session_len = first.save_session(&mut session).unwrap();
    session.truncate(session_len);
    first.close_notify().unwrap();
    drop(first);

    let mut second = Client::connect_psk(
        "127.0.0.1",
        port,
        identity,
        &key,
        ConnectOptions {
            read_timeout_ms: 100,
            saved_session: Some(&session),
            ..ConnectOptions::default()
        },
    )
    .unwrap();
    second.close_notify().unwrap();
    drop(second);

    let log = server.finish();
    assert!(
        log.contains("Reused session-id") && log.contains("1 session cache hits"),
        "OpenSSL must report an abbreviated second handshake:\n{log}"
    );
}
