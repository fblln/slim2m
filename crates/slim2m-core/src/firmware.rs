//! Allocation-free CoAP Block2 downloader for Firmware Update Pull.
//!
//! Socket and DNS ownership remain with the host. [`FirmwarePull::authority`] tells it
//! where to open a session, [`FirmwarePull::request`] renders the next GET, and
//! [`FirmwarePull::receive`] streams each response directly into the application's
//! [`FirmwareStorage`](crate::objects::FirmwareStorage).

use crate::blockwise::Block;
use crate::coap::{method, option, Encoder, Message, Type};
use crate::format::ContentFormat;
use crate::objects::FirmwareUpdate;
use crate::response::codes;
use crate::Error;

/// Progress made by one Firmware Pull response.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PullProgress {
    /// Another Block2 GET is required.
    More,
    /// The complete package was validated and entered Downloaded state.
    Complete,
}

/// Metadata for one sequential CoAP/CoAPS firmware download.
pub struct FirmwarePull {
    offset: usize,
    szx: u8,
    token: [u8; 8],
    token_len: u8,
    outstanding: bool,
}

impl FirmwarePull {
    /// Create a downloader requesting blocks of `2^(szx + 4)` bytes (`0..=6`).
    pub fn new(szx: u8) -> Result<Self, Error> {
        if szx > 6 {
            return Err(Error::Malformed);
        }
        Ok(Self {
            offset: 0,
            szx,
            token: [0; 8],
            token_len: 0,
            outstanding: false,
        })
    }

    /// Reset after an interruption so the next request starts at byte zero.
    pub fn restart(&mut self) {
        self.offset = 0;
        self.outstanding = false;
    }

    /// Number of package bytes accepted so far.
    pub const fn offset(&self) -> usize {
        self.offset
    }

    /// Authority portion of a supported Package URI, for host DNS/session routing.
    pub fn authority<'a>(&self, uri: &'a str) -> Result<&'a str, Error> {
        let (_, authority, _, _) = parse_uri(uri)?;
        Ok(authority)
    }

    /// Render the next confirmable CoAP GET with a Block2 request.
    pub fn request<'a>(
        &mut self,
        uri: &str,
        message_id: u16,
        token: &[u8],
        out: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        let (_, _, path, query) = parse_uri(uri)?;
        let block_size = 1usize << (self.szx + 4);
        if !self.offset.is_multiple_of(block_size) {
            return Err(Error::Malformed);
        }
        let block = Block {
            number: (self.offset / block_size) as u32,
            more: false,
            szx: self.szx,
        };
        let mut encoder = Encoder::new(out, Type::Con, method::GET, message_id, token)?;
        for segment in path.split('/').filter(|segment| !segment.is_empty()) {
            encoder.option_str(option::URI_PATH, segment)?;
        }
        if let Some(query) = query {
            for argument in query.split('&') {
                if argument.is_empty() {
                    return Err(Error::Malformed);
                }
                encoder.option_str(option::URI_QUERY, argument)?;
            }
        }
        encoder.option_uint(option::ACCEPT, ContentFormat::Opaque.id() as u32)?;
        encoder.option_uint(option::BLOCK2, block.encode()?)?;
        let len = encoder.finish();
        self.token[..token.len()].copy_from_slice(token);
        self.token_len = token.len() as u8;
        self.outstanding = true;
        Ok(&out[..len])
    }

    /// Validate one Block2 response and stream it into a Firmware Update object.
    pub fn receive(
        &mut self,
        datagram: &[u8],
        firmware: &mut FirmwareUpdate<'_>,
    ) -> Result<PullProgress, Error> {
        let message = Message::decode(datagram)?;
        if !self.outstanding
            || !message.is_response()
            || message.token != &self.token[..self.token_len as usize]
            || message.response_code() != codes::CONTENT
        {
            return Err(Error::Malformed);
        }
        if message.option_uint(option::CONTENT_FORMAT) != Some(ContentFormat::Opaque.id() as u32) {
            return Err(Error::UnsupportedFormat);
        }

        let block = match message.option_uint(option::BLOCK2) {
            Some(value) => Block::decode(value)?,
            None if self.offset == 0 => Block {
                number: 0,
                more: false,
                szx: self.szx,
            },
            None => return Err(Error::Malformed),
        };
        if block.offset()? != self.offset {
            return Err(Error::Malformed);
        }
        let block_size = 1usize << (block.szx + 4);
        if block.more && message.payload.len() != block_size {
            return Err(Error::Malformed);
        }
        firmware.pull_chunk(message.payload, block.more)?;
        self.outstanding = false;
        self.offset = self
            .offset
            .checked_add(message.payload.len())
            .ok_or(Error::CapacityExceeded)?;
        self.szx = block.szx;
        Ok(if block.more {
            PullProgress::More
        } else {
            PullProgress::Complete
        })
    }
}

fn parse_uri(uri: &str) -> Result<(&str, &str, &str, Option<&str>), Error> {
    if uri.contains('#') {
        return Err(Error::Malformed);
    }
    let (scheme, rest) = uri.split_once("://").ok_or(Error::Malformed)?;
    if !matches!(scheme, "coap" | "coaps") {
        return Err(Error::UnsupportedFormat);
    }
    let (authority, path_and_query) = rest.split_once('/').unwrap_or((rest, ""));
    if authority.is_empty() {
        return Err(Error::Malformed);
    }
    let (path, query) = path_and_query
        .split_once('?')
        .map_or((path_and_query, None), |(path, query)| (path, Some(query)));
    Ok((scheme, authority, path, query))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::objects::{FirmwareSource, FirmwareState, FirmwareStorage, FirmwareUpdateResult};

    struct Storage {
        bytes: [u8; 40],
        len: usize,
    }

    impl FirmwareStorage for Storage {
        fn begin(&mut self, _source: FirmwareSource<'_>) -> Result<(), FirmwareUpdateResult> {
            self.len = 0;
            Ok(())
        }
        fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), FirmwareUpdateResult> {
            let offset = offset as usize;
            let end = offset + bytes.len();
            self.bytes[offset..end].copy_from_slice(bytes);
            self.len = end;
            Ok(())
        }
        fn finish(&mut self) -> Result<(), FirmwareUpdateResult> {
            Ok(())
        }
        fn cancel(&mut self) {
            self.len = 0;
        }
    }

    fn response(
        out: &mut [u8],
        request: &Message<'_>,
        block: Option<Block>,
        payload: &[u8],
    ) -> usize {
        let mut encoder = Encoder::respond(out, request, codes::CONTENT, 0).unwrap();
        encoder
            .option_uint(option::CONTENT_FORMAT, ContentFormat::Opaque.id() as u32)
            .unwrap();
        if let Some(block) = block {
            encoder
                .option_uint(option::BLOCK2, block.encode().unwrap())
                .unwrap();
        }
        encoder.payload(payload).unwrap();
        encoder.finish()
    }

    #[test]
    fn pull_requests_uri_path_and_streams_negotiated_blocks_to_storage() {
        let mut storage = Storage {
            bytes: [0; 40],
            len: 0,
        };
        {
            let mut firmware = FirmwareUpdate::new(&mut storage);
            crate::model::Object::write(
                &mut firmware,
                crate::Path::parse("/5/0/1").unwrap(),
                crate::ResourceValue::Str("coaps://repo.example/fw/image?variant=a"),
            )
            .unwrap();
            let mut pull = FirmwarePull::new(1).unwrap();
            assert_eq!(
                pull.authority(firmware.package_uri().unwrap()).unwrap(),
                "repo.example"
            );

            let mut request_bytes = [0u8; 128];
            let request_len = pull
                .request(
                    firmware.package_uri().unwrap(),
                    1,
                    b"fw",
                    &mut request_bytes,
                )
                .unwrap()
                .len();
            let request = Message::decode(&request_bytes[..request_len]).unwrap();
            assert_eq!(request.option(option::URI_PATH), Some(&b"fw"[..]));
            assert!(request
                .options()
                .flatten()
                .any(|(number, value)| number == option::URI_PATH && value == b"image"));
            assert_eq!(request.option(option::URI_QUERY), Some(&b"variant=a"[..]));

            let first = [0x11; 16];
            let mut response_bytes = [0u8; 96];
            let response_len = response(
                &mut response_bytes,
                &request,
                Some(Block {
                    number: 0,
                    more: true,
                    szx: 0,
                }),
                &first,
            );
            assert_eq!(
                pull.receive(&response_bytes[..response_len], &mut firmware)
                    .unwrap(),
                PullProgress::More
            );
            assert_eq!(pull.offset(), 16);

            let request_len = pull
                .request(
                    firmware.package_uri().unwrap(),
                    2,
                    b"fw",
                    &mut request_bytes,
                )
                .unwrap()
                .len();
            let request = Message::decode(&request_bytes[..request_len]).unwrap();
            let requested = Block::decode(request.option_uint(option::BLOCK2).unwrap()).unwrap();
            assert_eq!(requested.number, 1);
            assert_eq!(requested.szx, 0);

            let last = [0x22; 8];
            let response_len = response(
                &mut response_bytes,
                &request,
                Some(Block {
                    number: 1,
                    more: false,
                    szx: 0,
                }),
                &last,
            );
            assert_eq!(
                pull.receive(&response_bytes[..response_len], &mut firmware)
                    .unwrap(),
                PullProgress::Complete
            );
            assert_eq!(firmware.state(), FirmwareState::Downloaded);
        }
        assert_eq!(storage.len, 24);
        assert_eq!(&storage.bytes[..16], &[0x11; 16]);
        assert_eq!(&storage.bytes[16..24], &[0x22; 8]);
    }

    #[test]
    fn pull_rejects_wrong_offsets_and_can_restart_after_interruption() {
        let mut storage = Storage {
            bytes: [0; 40],
            len: 0,
        };
        let mut firmware = FirmwareUpdate::new(&mut storage);
        crate::model::Object::write(
            &mut firmware,
            crate::Path::parse("/5/0/1").unwrap(),
            crate::ResourceValue::Str("coap://repo/fw"),
        )
        .unwrap();
        let mut pull = FirmwarePull::new(0).unwrap();
        let mut request_bytes = [0u8; 64];
        let request_len = pull
            .request(firmware.package_uri().unwrap(), 1, b"x", &mut request_bytes)
            .unwrap()
            .len();
        let request = Message::decode(&request_bytes[..request_len]).unwrap();
        let mut response_bytes = [0u8; 64];
        let response_len = response(
            &mut response_bytes,
            &request,
            Some(Block {
                number: 1,
                more: false,
                szx: 0,
            }),
            b"wrong",
        );
        assert_eq!(
            pull.receive(&response_bytes[..response_len], &mut firmware),
            Err(Error::Malformed)
        );
        firmware
            .download_failed(FirmwareUpdateResult::ConnectionLost)
            .unwrap();
        pull.restart();
        assert_eq!(pull.offset(), 0);
    }
}
