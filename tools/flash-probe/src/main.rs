#![no_std]
#![no_main]

use core::hint::black_box;
use slim2m_core::coap::Message;
use slim2m_core::format::{parse_plain_text, write_plain_text};
use slim2m_core::Writer;
use slim2m_core::{DataType, Path, ResourceValue};

#[cfg(feature = "common")]
struct FixedRng;

#[cfg(feature = "common")]
impl slim2m_core::Rng for FixedRng {
    fn fill(&mut self, dest: &mut [u8]) -> Result<(), slim2m_core::Error> {
        dest.fill(0x5a);
        Ok(())
    }
}

#[cfg(feature = "common")]
fn common_profile() {
    use slim2m_core::coap::{method, Encoder, Type};
    use slim2m_core::objects::{Device, Server};
    use slim2m_core::{Client, Endpoint, Input, Object, Policy, ServerId};

    let mut device = Device::new("slim2m", "probe", "1");
    let mut server_object = Server::new(1, 300);
    let mut objects: [&mut dyn Object; 2] = [&mut server_object, &mut device];
    let client: Client<'_, '_, 1, 1> = Client::new(&mut objects, Policy::default());
    let mut endpoint: Endpoint<'_, '_, 1, 1> = Endpoint::new(client, "urn:slim2m:probe");
    let Ok(server) = ServerId::new(1) else {
        return;
    };
    if endpoint.add_server(server).is_err() {
        return;
    }

    let mut output = [0u8; 512];
    let emitted = endpoint
        .handle(0, server, Input::Start, &mut output, &mut FixedRng)
        .map(|emit| emit.map(|emit| emit.bytes.len()));
    let _ = black_box(emitted);

    let mut request = [0u8; 64];
    let Ok(mut encoder) = Encoder::new(&mut request, Type::Con, method::GET, 7, b"r") else {
        return;
    };
    let Ok(path) = Path::parse("/3/0/0") else {
        return;
    };
    if encoder.uri_path(path).is_err() {
        return;
    }
    let request_len = encoder.finish();
    let mut response = [0u8; 256];
    let received = endpoint
        .receive(
            1,
            server,
            &request[..request_len],
            &mut response,
            &mut FixedRng,
        )
        .map(|emit| emit.map(|emit| emit.bytes.len()));
    let _ = black_box(received);
}

#[used]
#[link_section = ".vector_table.reset"]
static RESET_VECTOR: extern "C" fn() -> ! = Reset;

#[no_mangle]
extern "C" fn Reset() -> ! {
    let input = black_box(b"/3303/0/5700");
    let path = core::str::from_utf8(input).ok().and_then(|text| Path::parse(text).ok());
    let message = Message::decode(black_box(&[0x40, 0x01, 0, 1])).ok();
    let value = parse_plain_text(black_box("-42"), DataType::Integer).ok();
    let mut output = [0u8; 32];
    let mut writer = Writer::new(black_box(&mut output));
    let rendered =
        write_plain_text(black_box(&ResourceValue::Int(42)), &mut writer).ok();

    #[cfg(feature = "common")]
    let standard_objects = {
        use slim2m_core::objects::{Device, Server};
        let device = Device::new("slim2m", "probe", "1");
        let server = Server::new(1, 300);
        black_box((device.reboot_requested, server.short_server_id))
    };

    #[cfg(feature = "full")]
    let cbor = {
        let mut decoder = slim2m_core::senml::SenmlDecoder::new(black_box(&[0x80])).ok();
        decoder.as_mut().and_then(|decoder| decoder.next_record().ok())
    };

    black_box((path, message, value, rendered));
    #[cfg(feature = "common")]
    {
        black_box(standard_objects);
        common_profile();
    }
    #[cfg(feature = "full")]
    black_box(cbor);

    loop {
        core::hint::spin_loop();
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
