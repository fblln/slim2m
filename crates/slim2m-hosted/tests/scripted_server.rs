//! End-to-end tests: a scripted LwM2M server on the other end of a fake [`Datagram`].
//!
//! This is the only tier that exercises the whole `bytes in → bytes out` path, which is
//! exactly the path no unit test in `slim2m-core` can reach — those stop at the endpoint's
//! API, and the interesting failures live in the wiring between it and a transport.
//!
//! **In-process rather than over a loopback socket.** No ports to collide, no sleeps, no
//! flakes, and a dropped packet is one line instead of a firewall rule. `ARCHITECTURE.md`
//! §8 rules out a mocking framework; a struct holding two `VecDeque`s needs none.

use std::collections::VecDeque;
use std::time::Duration;

use slim2m_core::coap::{method, option, Encoder, Message, Type};
use slim2m_core::endpoint::Endpoint;
use slim2m_core::machine::{Client, Input, Policy, State};
use slim2m_core::model::{Access, DataType, ResourceDef, ResourceValue};
use slim2m_core::objects::Server;
use slim2m_core::response::{codes, Code};
use slim2m_core::{Clock, Error, Millis, Object, Path, Rng, ServerId};
use slim2m_hosted::{Datagram, Runtime};

// -- test doubles ---------------------------------------------------------

/// A transport whose "network" is two queues.
///
/// Packet loss needs no switch: not delivering a response *is* a lost response, which is
/// exactly what the retransmission test wants.
#[derive(Default)]
struct FakeLink {
    /// Datagrams the client has sent, in order.
    sent: VecDeque<Vec<u8>>,
    /// Datagrams waiting to be delivered to the client.
    inbound: VecDeque<Vec<u8>>,
}

/// Shared so the test body can play the server between `step` calls.
#[derive(Clone, Default)]
struct Link(std::rc::Rc<std::cell::RefCell<FakeLink>>);

impl Link {
    fn take_sent(&self) -> Option<Vec<u8>> {
        self.0.borrow_mut().sent.pop_front()
    }

    fn deliver(&self, datagram: Vec<u8>) {
        self.0.borrow_mut().inbound.push_back(datagram);
    }

    fn sent_count(&self) -> usize {
        self.0.borrow().sent.len()
    }
}

impl Datagram for Link {
    fn send(&mut self, data: &[u8]) -> Result<(), Error> {
        self.0.borrow_mut().sent.push_back(data.to_vec());
        Ok(())
    }

    fn recv(&mut self, dest: &mut [u8]) -> Result<Option<usize>, Error> {
        match self.0.borrow_mut().inbound.pop_front() {
            Some(datagram) => {
                let len = datagram.len().min(dest.len());
                dest[..len].copy_from_slice(&datagram[..len]);
                Ok(Some(len))
            }
            // Nothing waiting reads as a timeout, exactly as a real socket would.
            None => Ok(None),
        }
    }

    fn set_read_timeout(&mut self, _timeout: Duration) -> Result<(), Error> {
        Ok(())
    }
}

/// A clock the test advances by hand, so retransmission timing is exact rather than raced.
#[derive(Clone, Default)]
struct TestClock(std::rc::Rc<std::cell::Cell<Millis>>);

impl TestClock {
    fn advance(&self, ms: Millis) {
        self.0.set(self.0.get() + ms);
    }

    fn set(&self, ms: Millis) {
        self.0.set(ms);
    }
}

impl Clock for TestClock {
    fn now(&self) -> Millis {
        self.0.get()
    }
}

struct ZeroRng;

impl Rng for ZeroRng {
    fn fill(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        dest.fill(0);
        Ok(())
    }
}

/// Counts executions, so a duplicate request that slipped through dedup is visible.
struct CountingDevice {
    reboots: std::rc::Rc<std::cell::Cell<u32>>,
}

impl Object for CountingDevice {
    fn id(&self) -> u16 {
        3
    }
    fn instances(&self) -> &[u16] {
        &[0]
    }
    fn resources(&self) -> &[ResourceDef] {
        const RESOURCES: &[ResourceDef] = &[
            ResourceDef {
                id: 0,
                access: Access::R,
                multiple: false,
                ty: DataType::String,
            },
            ResourceDef {
                id: 4,
                access: Access::E,
                multiple: false,
                ty: DataType::Opaque,
            },
        ];
        RESOURCES
    }
    fn read(&self, path: Path) -> Result<ResourceValue<'_>, Error> {
        match path.resource() {
            Some(0) => Ok(ResourceValue::Str("slim2m")),
            _ => Err(Error::NotFound),
        }
    }
    fn execute(&mut self, path: Path, _args: &[u8]) -> Result<(), Error> {
        match path.resource() {
            Some(4) => {
                self.reboots.set(self.reboots.get() + 1);
                Ok(())
            }
            _ => Err(Error::NotAllowed),
        }
    }
}

// -- the scripted server --------------------------------------------------

fn sid() -> ServerId {
    ServerId::new(1).unwrap()
}

/// Build the 2.01 Created a server answers a Register with, carrying the location.
fn created(request: &Message<'_>, buf: &mut [u8]) -> usize {
    let mut enc = Encoder::respond(buf, request, codes::CREATED, 0).unwrap();
    enc.option_str(option::LOCATION_PATH, "rd").unwrap();
    enc.option_str(option::LOCATION_PATH, "demo1").unwrap();
    enc.finish()
}

fn simple_response(request: &Message<'_>, code: Code, buf: &mut [u8]) -> usize {
    Encoder::respond(buf, request, code, 0).unwrap().finish()
}

/// A server-initiated request, e.g. `GET /3/0/0`.
fn server_request(method_code: u8, path: &str, id: u16, token: &[u8], buf: &mut [u8]) -> usize {
    let mut enc = Encoder::new(buf, Type::Con, method_code, id, token).unwrap();
    enc.uri_path(Path::parse(path).unwrap()).unwrap();
    enc.finish()
}

/// Everything a test needs: a driven runtime plus the wire it talks over.
macro_rules! harness {
    ($runtime:ident, $link:ident, $clock:ident, $reboots:ident) => {
        let $link = Link::default();
        let $clock = TestClock::default();
        let $reboots = std::rc::Rc::new(std::cell::Cell::new(0u32));
        let mut server_object = Server::new(1, 300);
        let mut device = CountingDevice {
            reboots: std::rc::Rc::clone(&$reboots),
        };
        let mut objects: [&mut dyn Object; 2] = [&mut server_object, &mut device];
        let client: Client<'_, '_, 1, 8> = Client::new(&mut objects, Policy::default());
        let endpoint: Endpoint<'_, '_, 1, 8> = Endpoint::new(client, "urn:test:1");
        let mut endpoint = endpoint;
        endpoint.add_server(sid()).unwrap();
        #[allow(unused_mut)]
        let mut $runtime: Runtime<'_, '_, Link, ZeroRng, TestClock, 512> =
            Runtime::new(endpoint, $link.clone(), ZeroRng, $clock.clone(), sid());
    };
}

/// Register, answer 2.01, and leave the client Registered.
macro_rules! register {
    ($runtime:ident, $link:ident) => {{
        $runtime.drive(Input::Start).unwrap();
        let request_bytes = $link.take_sent().expect("Start must send a Register");
        let request = Message::decode(&request_bytes).unwrap();
        let mut response = [0u8; 256];
        let n = created(&request, &mut response);
        $link.deliver(response[..n].to_vec());
        $runtime.step().unwrap();
        request_bytes
    }};
}

// -- tests ----------------------------------------------------------------

#[test]
fn registers_reads_and_deregisters() {
    harness!(runtime, link, clock, _reboots);

    // --- Register
    let request_bytes = register!(runtime, link);
    let request = Message::decode(&request_bytes).unwrap();
    assert_eq!(request.code, method::POST);
    assert_eq!(request.option(option::URI_PATH).unwrap(), b"rd");
    let payload = core::str::from_utf8(request.payload).unwrap();
    assert!(payload.contains("</3/0>"), "object list: {payload}");
    assert_eq!(runtime.state(), Some(State::Registered));

    // --- Read, server-initiated
    let mut get = [0u8; 128];
    let n = server_request(method::GET, "/3/0/0", 0x1111, b"rt", &mut get);
    link.deliver(get[..n].to_vec());
    runtime.step().unwrap();

    let response = link.take_sent().expect("the Read must be answered");
    let response = Message::decode(&response).unwrap();
    assert_eq!(response.response_code(), codes::CONTENT);
    assert_eq!(response.token, b"rt");
    assert_eq!(response.payload, b"slim2m");

    // --- De-register
    runtime.drive(Input::Stop).unwrap();
    let bytes = link.take_sent().expect("Stop must send a De-register");
    let deregister = Message::decode(&bytes).unwrap();
    assert_eq!(deregister.code, method::DELETE);
    let path: Vec<&[u8]> = deregister
        .options()
        .flatten()
        .filter(|(number, _)| *number == option::URI_PATH)
        .map(|(_, value)| value)
        .collect();
    assert_eq!(
        path,
        vec![&b"rd"[..], &b"demo1"[..]],
        "DELETE must target the location the server assigned, in order"
    );

    let mut ack = [0u8; 64];
    let n = simple_response(&deregister, codes::DELETED, &mut ack);
    link.deliver(ack[..n].to_vec());
    runtime.step().unwrap();
    assert_eq!(runtime.state(), Some(State::Stopped));
}

/// A lost Register must be retransmitted with the same message ID, so the server treats
/// it as the same exchange rather than a second registration.
#[test]
fn a_dropped_register_is_retransmitted() {
    harness!(runtime, link, clock, _reboots);

    runtime.drive(Input::Start).unwrap();
    let first = link.take_sent().expect("Register");
    let first_id = Message::decode(&first).unwrap().id;

    // No response. Step at the deadline and the message must go out again.
    let due = runtime
        .endpoint_mut()
        .wake_at()
        .expect("a timer must be armed");
    clock.set(due);
    runtime.step().unwrap();

    let again = link
        .take_sent()
        .expect("the Register must be retransmitted");
    let again = Message::decode(&again).unwrap();
    assert_eq!(again.id, first_id, "same exchange, same message ID");
    assert_eq!(again.code, method::POST);
    assert_eq!(runtime.state(), Some(State::Registering));
}

/// The whole point of deduplication: a retransmitted Execute must not fire twice.
#[test]
fn a_duplicated_request_is_not_executed_twice() {
    harness!(runtime, link, clock, reboots);
    register!(runtime, link);

    let mut exec = [0u8; 128];
    let n = server_request(method::POST, "/3/0/4", 0x2222, b"ex", &mut exec);

    link.deliver(exec[..n].to_vec());
    runtime.step().unwrap();
    let first = link.take_sent().expect("the Execute must be answered");
    let first = Message::decode(&first).unwrap();

    // The identical datagram arrives again — a retransmission, not a new request.
    clock.advance(500);
    link.deliver(exec[..n].to_vec());
    runtime.step().unwrap();
    let second = link
        .take_sent()
        .expect("the duplicate must still be answered");
    let second = Message::decode(&second).unwrap();

    assert_eq!(
        second.response_code(),
        first.response_code(),
        "the cached code is replayed"
    );
    assert_eq!(second.id, first.id);
    // Execute is reached for the first request, while the duplicate is answered entirely
    // from the deduplication cache.
    assert_eq!(
        reboots.get(),
        1,
        "the data model must be reached exactly once per message ID"
    );
}

/// An idle client must not spin: with nothing to do and nothing arriving, stepping
/// repeatedly puts no traffic on the wire.
#[test]
fn an_idle_registered_client_sends_nothing() {
    harness!(runtime, link, clock, _reboots);
    register!(runtime, link);
    assert_eq!(link.sent_count(), 0, "registration settled");

    for _ in 0..50 {
        clock.advance(10);
        runtime.step().unwrap();
    }
    assert_eq!(
        link.sent_count(),
        0,
        "an idle client must not chatter — a stale wake deadline that never clears \
         produces exactly this failure"
    );
}

/// Half the lifetime later, the client must refresh its registration by itself.
#[test]
fn the_registration_is_refreshed_at_half_the_lifetime() {
    harness!(runtime, link, clock, _reboots);
    register!(runtime, link);

    // Policy default lifetime is 300 s, so the Update is due at 150 s.
    clock.set(150_000);
    runtime.step().unwrap();

    let bytes = link.take_sent().expect("an Update must be sent");
    let update = Message::decode(&bytes).unwrap();
    assert_eq!(update.code, method::POST);
    let path: Vec<&[u8]> = update
        .options()
        .flatten()
        .filter(|(number, _)| *number == option::URI_PATH)
        .map(|(_, value)| value)
        .collect();
    assert_eq!(
        path,
        vec![&b"rd"[..], &b"demo1"[..]],
        "an Update goes to the location, not to /rd"
    );
    assert_eq!(runtime.state(), Some(State::Updating));
}

/// A server that forgets the registration answers 4.04, which per Core §5.3.2 means
/// re-register rather than retry the Update.
#[test]
fn a_rejected_update_causes_a_re_register() {
    harness!(runtime, link, clock, _reboots);
    register!(runtime, link);

    clock.set(150_000);
    runtime.step().unwrap();
    let bytes = link.take_sent().expect("Update");
    let update = Message::decode(&bytes).unwrap();

    let mut response = [0u8; 64];
    let n = simple_response(&update, codes::NOT_FOUND, &mut response);
    link.deliver(response[..n].to_vec());
    runtime.step().unwrap();

    // Either the Register goes out immediately or a retry timer is armed for it; both are
    // "no longer trying to Update this registration".
    assert_ne!(runtime.state(), Some(State::Registered));
    assert_ne!(runtime.state(), Some(State::Updating));
}

/// Nothing arriving is a timeout, not a failure. Treating it as an error is the classic
/// way to build a client that cannot idle.
#[test]
fn a_read_timeout_is_not_an_error() {
    harness!(runtime, link, clock, _reboots);
    let _ = &link;
    clock.advance(1);
    runtime
        .step()
        .expect("an empty network must not be an error");
}
