//! RFC 7959 Block1/Block2 arithmetic and bounded request assembly.
//!
//! Payload storage remains caller-owned. [`Block1Receiver`] retains only exchange
//! metadata, so its RAM cost is fixed and visible independently of the largest transfer.

use crate::access::ServerId;
use crate::response::{codes, Code};
use crate::{Error, Path};

/// One decoded Block1 or Block2 option.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Block {
    /// Zero-based block number.
    pub number: u32,
    /// More-blocks flag.
    pub more: bool,
    /// Size exponent, where 0 is 16 bytes and 6 is 1024 bytes.
    pub szx: u8,
}

impl Block {
    /// Decode the unsigned CoAP option value. SZX 7 (BERT) is invalid for UDP.
    pub fn decode(value: u32) -> Result<Self, Error> {
        if value > 0x00ff_ffff || value & 0x7 == 7 {
            return Err(Error::Malformed);
        }
        Ok(Self {
            number: value >> 4,
            more: value & 0x8 != 0,
            szx: (value & 0x7) as u8,
        })
    }

    /// Encode the unsigned CoAP option value.
    pub fn encode(self) -> Result<u32, Error> {
        if self.number > 0x000f_ffff || self.szx > 6 {
            return Err(Error::Malformed);
        }
        Ok((self.number << 4) | (u32::from(self.more) << 3) | self.szx as u32)
    }

    /// Payload capacity of this block.
    pub const fn size(self) -> usize {
        1usize << (self.szx + 4)
    }

    /// Byte offset represented by NUM and SZX.
    pub fn offset(self) -> Result<usize, Error> {
        (self.number as usize)
            .checked_mul(self.size())
            .ok_or(Error::Malformed)
    }
}

/// Identity of one Block1 request body across its CoAP exchanges.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TransferKey {
    /// Server transport carrying the request.
    pub server: ServerId,
    /// Request method code.
    pub method: u8,
    /// Numeric LwM2M target.
    pub path: Path,
    token: [u8; 8],
    token_len: u8,
}

impl TransferKey {
    /// Build a key from the stable request fields.
    pub fn new(server: ServerId, method: u8, path: Path, token: &[u8]) -> Result<Self, Error> {
        if token.len() > 8 {
            return Err(Error::Malformed);
        }
        let mut stored = [0u8; 8];
        stored[..token.len()].copy_from_slice(token);
        Ok(Self {
            server,
            method,
            path,
            token: stored,
            token_len: token.len() as u8,
        })
    }

    /// Request token.
    pub fn token(&self) -> &[u8] {
        &self.token[..self.token_len as usize]
    }
}

/// Why a Block1 fragment was rejected.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Block1Error {
    /// The fragment does not begin at the next required byte offset.
    Incomplete,
    /// The caller-provided body buffer cannot hold the transfer.
    TooLarge,
    /// Option, payload length, or exchange identity is malformed.
    Malformed,
    /// Another Block1 exchange already occupies this receiver.
    Busy,
}

impl Block1Error {
    /// CoAP response code required for this failure.
    pub const fn response_code(self) -> Code {
        match self {
            Block1Error::Incomplete => codes::ENTITY_INCOMPLETE,
            Block1Error::TooLarge => codes::ENTITY_TOO_LARGE,
            Block1Error::Malformed => codes::BAD_REQUEST,
            Block1Error::Busy => codes::SERVICE_UNAVAILABLE,
        }
    }
}

/// Result of accepting one Block1 fragment.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Block1Outcome {
    /// More data is required; reply 2.31 Continue and echo this negotiated option.
    Continue(Block),
    /// The complete body occupies `buffer[..len]`.
    Complete {
        /// Number of assembled body bytes.
        len: usize,
    },
}

/// Metadata-only assembler for one Block1 transfer.
#[derive(Clone, Copy, Debug)]
pub struct Block1Receiver {
    key: Option<TransferKey>,
    len: usize,
    max_szx: u8,
    complete: bool,
}

impl Default for Block1Receiver {
    fn default() -> Self {
        Self::new()
    }
}

impl Block1Receiver {
    /// Empty receiver.
    pub const fn new() -> Self {
        Self {
            key: None,
            len: 0,
            max_szx: 6,
            complete: false,
        }
    }

    /// Discard the active partial request.
    pub fn reset(&mut self) {
        self.key = None;
        self.len = 0;
        self.max_szx = 6;
        self.complete = false;
    }

    /// Accept one fragment into a caller-owned complete-body buffer.
    ///
    /// `max_szx` is the largest block exponent the receiver is willing to accept and
    /// enables downward size negotiation in the echoed Continue option.
    pub fn accept(
        &mut self,
        key: TransferKey,
        mut block: Block,
        payload: &[u8],
        max_szx: u8,
        buffer: &mut [u8],
    ) -> Result<Block1Outcome, Block1Error> {
        if max_szx > 6 || block.szx > 6 {
            return Err(Block1Error::Malformed);
        }
        if self.complete {
            let offset = block.offset().map_err(|_| Block1Error::Malformed)?;
            let end = offset
                .checked_add(payload.len())
                .ok_or(Block1Error::Malformed)?;
            if self.key == Some(key)
                && !block.more
                && end == self.len
                && buffer.get(offset..end) == Some(payload)
            {
                return Ok(Block1Outcome::Complete { len: self.len });
            }
            if block.number == 0 {
                self.reset();
            } else {
                return Err(Block1Error::Incomplete);
            }
        }
        if self.key.is_none() {
            if block.number != 0 {
                return Err(Block1Error::Incomplete);
            }
            self.key = Some(key);
            self.max_szx = max_szx;
        } else if self.key != Some(key) {
            return Err(Block1Error::Busy);
        }
        let negotiated = self.max_szx.min(max_szx);
        if block.szx > negotiated {
            // The peer must retry this offset using the smaller echoed SZX.
            block.szx = negotiated;
            block.number = (self.len / block.size()) as u32;
            block.more = true;
            return Ok(Block1Outcome::Continue(block));
        }
        let offset = block.offset().map_err(|_| Block1Error::Malformed)?;
        if offset < self.len
            && offset
                .checked_add(payload.len())
                .is_some_and(|end| end == self.len)
            && block.more
        {
            if buffer.get(offset..self.len) != Some(payload) {
                return Err(Block1Error::Incomplete);
            }
            return Ok(Block1Outcome::Continue(Block {
                number: block.number,
                more: true,
                szx: negotiated,
            }));
        }
        if offset != self.len {
            return Err(Block1Error::Incomplete);
        }
        if payload.len() > block.size() || (block.more && payload.len() != block.size()) {
            return Err(Block1Error::Malformed);
        }
        let end = self
            .len
            .checked_add(payload.len())
            .ok_or(Block1Error::TooLarge)?;
        if end > buffer.len() {
            self.reset();
            return Err(Block1Error::TooLarge);
        }
        buffer[self.len..end].copy_from_slice(payload);
        self.len = end;
        if block.more {
            Ok(Block1Outcome::Continue(Block {
                number: block.number,
                more: true,
                szx: negotiated,
            }))
        } else {
            let len = self.len;
            self.complete = true;
            Ok(Block1Outcome::Complete { len })
        }
    }
}

/// One selected Block2 response slice.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Block2Slice<'a> {
    /// Response option to emit.
    pub block: Block,
    /// Payload bytes for this block.
    pub payload: &'a [u8],
}

/// Select a Block2 response, honoring the smaller of the peer and server SZX values.
pub fn select_block2(
    payload: &[u8],
    requested: Block,
    max_szx: u8,
) -> Result<Block2Slice<'_>, Block1Error> {
    if max_szx > 6 || requested.szx > 6 {
        return Err(Block1Error::Malformed);
    }
    let szx = requested.szx.min(max_szx);
    let size = 1usize << (szx + 4);
    // NUM is expressed in units of the requested SZX. When the server reduces SZX, the
    // same byte offset becomes a correspondingly larger NUM.
    let requested_offset = requested.offset().map_err(|_| Block1Error::Malformed)?;
    let number = requested_offset / size;
    if requested_offset >= payload.len() && !(requested_offset == 0 && payload.is_empty()) {
        return Err(Block1Error::Incomplete);
    }
    let end = requested_offset.saturating_add(size).min(payload.len());
    Ok(Block2Slice {
        block: Block {
            number: number as u32,
            more: end < payload.len(),
            szx,
        },
        payload: &payload[requested_offset..end],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sid(value: u16) -> ServerId {
        ServerId::new(value).unwrap()
    }

    fn key() -> TransferKey {
        TransferKey::new(sid(1), 3, Path::parse("/5/0/0").unwrap(), b"fw").unwrap()
    }

    #[test]
    fn block_option_round_trips_and_rejects_udp_bert() {
        let block = Block {
            number: 0xabc,
            more: true,
            szx: 4,
        };
        assert_eq!(Block::decode(block.encode().unwrap()).unwrap(), block);
        assert_eq!(Block::decode(7), Err(Error::Malformed));
    }

    #[test]
    fn payload_larger_than_a_block_transfers_in_both_directions() {
        let source = [0x5a; 96];
        let mut assembled = [0u8; 128];
        let mut receiver = Block1Receiver::new();
        for number in 0..3 {
            let block = Block {
                number,
                more: number < 2,
                szx: 1,
            };
            let outcome = receiver
                .accept(
                    key(),
                    block,
                    &source[number as usize * 32..number as usize * 32 + 32],
                    1,
                    &mut assembled,
                )
                .unwrap();
            if number < 2 {
                assert!(matches!(outcome, Block1Outcome::Continue(_)));
                if number == 0 {
                    assert_eq!(
                        receiver
                            .accept(key(), block, &source[..32], 1, &mut assembled,)
                            .unwrap(),
                        outcome,
                        "an identical CoAP retransmission is idempotent"
                    );
                }
            } else {
                assert_eq!(outcome, Block1Outcome::Complete { len: 96 });
            }
        }
        assert_eq!(assembled[..96], source);

        for number in 0..3 {
            let selected = select_block2(
                &source,
                Block {
                    number,
                    more: false,
                    szx: 1,
                },
                1,
            )
            .unwrap();
            assert_eq!(
                selected.payload,
                &source[number as usize * 32..number as usize * 32 + 32]
            );
            assert_eq!(selected.block.more, number < 2);
        }
    }

    #[test]
    fn smaller_szx_is_negotiated_without_changing_the_byte_offset() {
        let source = [0u8; 256];
        let selected = select_block2(
            &source,
            Block {
                number: 1,
                more: false,
                szx: 3,
            },
            1,
        )
        .unwrap();
        assert_eq!(selected.block.number, 4);
        assert_eq!(selected.block.szx, 1);
        assert_eq!(selected.payload.len(), 32);

        let mut receiver = Block1Receiver::new();
        let mut assembled = [0u8; 64];
        assert_eq!(
            receiver
                .accept(
                    key(),
                    Block {
                        number: 0,
                        more: true,
                        szx: 3,
                    },
                    &[],
                    1,
                    &mut assembled,
                )
                .unwrap(),
            Block1Outcome::Continue(Block {
                number: 0,
                more: true,
                szx: 1,
            })
        );
    }

    #[test]
    fn out_of_order_and_oversize_block1_are_precise_errors() {
        let mut receiver = Block1Receiver::new();
        let mut assembled = [0u8; 32];
        assert_eq!(
            receiver.accept(
                key(),
                Block {
                    number: 1,
                    more: false,
                    szx: 0,
                },
                &[0; 16],
                0,
                &mut assembled,
            ),
            Err(Block1Error::Incomplete)
        );
        assert_eq!(
            Block1Error::Incomplete.response_code(),
            codes::ENTITY_INCOMPLETE
        );

        assert_eq!(
            receiver.accept(
                key(),
                Block {
                    number: 0,
                    more: true,
                    szx: 1,
                },
                &[0; 32],
                1,
                &mut [0u8; 16],
            ),
            Err(Block1Error::TooLarge)
        );
        assert_eq!(
            Block1Error::TooLarge.response_code(),
            codes::ENTITY_TOO_LARGE
        );
    }
}
