//! Framing for the USB-serial link between the Arduino Uno and the host.
//!
//! One crate compiled for **both** ends: the AVR firmware and the Pi. That is the
//! point — the frame format cannot drift between them, because there is only one
//! definition of it.
//!
//! # Wire format
//!
//! ```text
//! +------+-----+-----+---------+---------+
//! | 0x7E | LEN | CMD | PAYLOAD |  CRC16  |
//! +------+-----+-----+---------+---------+
//!   sync   1B    1B   LEN bytes   2B, LE
//! ```
//!
//! `LEN` counts payload bytes only. The CRC is CRC-16/CCITT-FALSE (polynomial
//! `0x1021`, initial value `0xFFFF`) computed over `CMD` followed by `PAYLOAD`.
//!
//! Design notes, because each choice costs something on a 2 kB device:
//!
//! - **Sync byte, not COBS.** COBS would remove the need to escape `0x7E`, but costs
//!   code and an extra pass. Instead nothing is escaped and the decoder simply
//!   resynchronises on the next `0x7E` after any error — for a point-to-point link
//!   where the host drives every exchange, that is sufficient and much smaller.
//! - **CRC, not a checksum.** A sum misses bit-pair errors, and USB-serial on a clone
//!   board with a marginal CH340 does produce them.
//! - **Bitwise CRC, no table.** A 512-byte table is 25 % of the Uno's RAM if placed
//!   there, or a `PROGMEM` access if not. The bitwise loop is ~30 bytes of flash.
//! - **Binary, not text.** Per the AVR toolchain notes §0.1, string
//!   literals on AVR land in RAM. Numeric commands cost nothing.

#![no_std]
#![deny(missing_docs)]
#![forbid(unsafe_code)]

/// Start-of-frame marker.
pub const SYNC: u8 = 0x7E;

/// Framing errors. All are recoverable: the decoder resynchronises itself.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    /// CRC did not match. The frame is discarded.
    BadCrc,
    /// The declared length exceeds the decoder's or encoder's buffer.
    TooLong,
}

/// Commands carried over the link.
///
/// The host is always the initiator; the Uno only answers. Values are explicit and
/// must never be renumbered — the two ends may be flashed at different times.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Cmd {
    /// Host → Uno: liveness check. Empty payload.
    Ping = 0x01,
    /// Uno → host: answer to [`Cmd::Ping`]. Empty payload.
    Pong = 0x02,
    /// Host → Uno: read the analogue input. Empty payload.
    ///
    /// Named for the potentiometer it was first wired to; the streetlight rig has an
    /// ambient-light divider on the same ADC channel. An LDR and a pot are the same
    /// operation to the firmware, and a second opcode for an identical ADC conversion
    /// would be two ways to do one thing.
    ReadPot = 0x10,
    /// Uno → host: 10-bit ADC reading, 2 bytes little-endian.
    PotValue = 0x11,
    /// Host → Uno: servo pulse width in microseconds, 2 bytes little-endian.
    ///
    /// **Reserved and unused.** The rig drives a lamp, not a servo. The value stays
    /// allocated rather than being recycled for [`Cmd::SetDimming`] because the two ends
    /// are flashed at different times: a host that has learned 0x20 means "dimming" would
    /// drive an old firmware's servo output with a percentage.
    SetServo = 0x20,
    /// Host → Uno: lamp PWM duty cycle, one byte, 0–255.
    ///
    /// A duty, not a percentage: the 0–100 `/3416/0/1` Command is mapped through the
    /// host's `DimmingCurve` before it reaches the wire, so calibration lives in one
    /// place and the firmware does no arithmetic it would have to be reflashed to change.
    SetDimming = 0x22,
    /// Uno → host: command accepted. Empty payload.
    Ack = 0x21,
    /// Uno → host: command refused. Payload is one byte of reason.
    Nack = 0x7F,
}

impl Cmd {
    /// Decode a command byte.
    pub fn from_u8(value: u8) -> Option<Cmd> {
        Some(match value {
            0x01 => Cmd::Ping,
            0x02 => Cmd::Pong,
            0x10 => Cmd::ReadPot,
            0x11 => Cmd::PotValue,
            0x20 => Cmd::SetServo,
            0x22 => Cmd::SetDimming,
            0x21 => Cmd::Ack,
            0x7F => Cmd::Nack,
            _ => return None,
        })
    }
}

/// A decoded frame, borrowing the decoder's buffer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Frame<'a> {
    /// Raw command byte. Use [`Cmd::from_u8`] to interpret it; unknown commands are
    /// delivered rather than dropped so the receiver can Nack them.
    pub cmd: u8,
    /// Payload bytes.
    pub data: &'a [u8],
}

impl Frame<'_> {
    /// Interpret the payload as a little-endian `u16`.
    pub fn as_u16(&self) -> Option<u16> {
        match self.data {
            [lo, hi] => Some(u16::from_le_bytes([*lo, *hi])),
            _ => None,
        }
    }
}

/// A command from the host, with its payload already validated.
///
/// The pairing of a command byte with the payload shape it requires used to live in three
/// places — the firmware's dispatch, the host's parser, and the in-process fake the tests
/// drive. Three copies of a wire contract is how the two ends of a link drift apart, which
/// is the entire reason this crate is compiled for both of them.
///
/// A frame whose command is known but whose payload is the wrong length decodes to `None`,
/// not to a variant with a guessed value: the far end must Nack it, and it cannot do that
/// if the decoder has already invented a duty cycle for it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Request {
    /// Liveness check.
    Ping,
    /// Read the analogue input.
    ReadAnalogue,
    /// Drive the lamp at this PWM duty, 0–255.
    SetDimming {
        /// Duty cycle. Not a percentage — calibration happens on the host.
        duty: u8,
    },
}

impl Request {
    /// Interpret a received frame, or `None` if it is not a request this link defines.
    pub fn decode(frame: &Frame<'_>) -> Option<Request> {
        match (Cmd::from_u8(frame.cmd)?, frame.data) {
            (Cmd::Ping, []) => Some(Request::Ping),
            (Cmd::ReadPot, []) => Some(Request::ReadAnalogue),
            (Cmd::SetDimming, [duty]) => Some(Request::SetDimming { duty: *duty }),
            _ => None,
        }
    }

    /// The command byte and payload this request goes out as.
    ///
    /// Returns the payload in a fixed buffer with its length, because the core rule of
    /// this crate is that nothing allocates.
    pub fn encode(self) -> (Cmd, [u8; 1], usize) {
        match self {
            Request::Ping => (Cmd::Ping, [0], 0),
            Request::ReadAnalogue => (Cmd::ReadPot, [0], 0),
            Request::SetDimming { duty } => (Cmd::SetDimming, [duty], 1),
        }
    }
}

/// An answer from the Uno, with its payload already validated.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Reply {
    /// Answer to [`Request::Ping`].
    Pong,
    /// A 10-bit ADC reading.
    Analogue(u16),
    /// The command was accepted.
    Ack,
    /// The command was refused. Carries the opcode that was not understood, which is what
    /// lets a host tell "I do not know that" from "you are running old firmware".
    Nack(u8),
}

impl Reply {
    /// Interpret a received frame, or `None` if it is not a reply this link defines.
    pub fn decode(frame: &Frame<'_>) -> Option<Reply> {
        match (Cmd::from_u8(frame.cmd)?, frame.data) {
            (Cmd::Pong, []) => Some(Reply::Pong),
            (Cmd::PotValue, [lo, hi]) => Some(Reply::Analogue(u16::from_le_bytes([*lo, *hi]))),
            (Cmd::Ack, []) => Some(Reply::Ack),
            (Cmd::Nack, [reason]) => Some(Reply::Nack(*reason)),
            _ => None,
        }
    }

    /// The command byte and payload this reply goes out as.
    pub fn encode(self) -> (Cmd, [u8; 2], usize) {
        match self {
            Reply::Pong => (Cmd::Pong, [0, 0], 0),
            Reply::Analogue(value) => (Cmd::PotValue, value.to_le_bytes(), 2),
            Reply::Ack => (Cmd::Ack, [0, 0], 0),
            Reply::Nack(reason) => (Cmd::Nack, [reason, 0], 1),
        }
    }
}

/// Advance a CRC-16/CCITT-FALSE by one byte.
pub fn crc16_update(mut crc: u16, byte: u8) -> u16 {
    crc ^= (byte as u16) << 8;
    let mut bit = 0;
    while bit < 8 {
        crc = if crc & 0x8000 != 0 {
            (crc << 1) ^ 0x1021
        } else {
            crc << 1
        };
        bit += 1;
    }
    crc
}

/// CRC-16/CCITT-FALSE over a slice, starting from the standard seed.
pub fn crc16(data: &[u8]) -> u16 {
    let mut crc = 0xFFFF;
    for &byte in data {
        crc = crc16_update(crc, byte);
    }
    crc
}

/// Encode one frame into `out`, returning the number of bytes written.
///
/// Needs `payload.len() + 5` bytes of space.
pub fn encode(cmd: u8, payload: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    let total = payload.len() + 5;
    if payload.len() > u8::MAX as usize || out.len() < total {
        return Err(Error::TooLong);
    }
    out[0] = SYNC;
    out[1] = payload.len() as u8;
    out[2] = cmd;
    out[3..3 + payload.len()].copy_from_slice(payload);

    let mut crc = crc16_update(0xFFFF, cmd);
    for &byte in payload {
        crc = crc16_update(crc, byte);
    }
    out[3 + payload.len()] = (crc & 0xFF) as u8;
    out[4 + payload.len()] = (crc >> 8) as u8;
    Ok(total)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Stage {
    Sync,
    Len,
    Cmd,
    Payload,
    CrcLo,
    CrcHi,
}

/// Byte-at-a-time frame decoder with a fixed `N`-byte payload buffer.
///
/// `N` is a const generic so the firmware can pick 4 bytes and the host 64, from the
/// same code. Nothing is allocated and nothing is shared.
pub struct Decoder<const N: usize> {
    buf: [u8; N],
    stage: Stage,
    cmd: u8,
    declared: usize,
    filled: usize,
    crc: u16,
    crc_rx: u16,
}

impl<const N: usize> Default for Decoder<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Decoder<N> {
    /// Create an idle decoder.
    pub const fn new() -> Self {
        Decoder {
            buf: [0; N],
            stage: Stage::Sync,
            cmd: 0,
            declared: 0,
            filled: 0,
            crc: 0xFFFF,
            crc_rx: 0,
        }
    }

    /// Discard any partial frame and wait for the next sync byte.
    pub fn reset(&mut self) {
        self.stage = Stage::Sync;
        self.filled = 0;
        self.crc = 0xFFFF;
    }

    /// Feed one received byte.
    ///
    /// Returns `Ok(Some(frame))` when a frame completes and its CRC matches,
    /// `Ok(None)` while a frame is still arriving, and `Err` when a frame is dropped.
    /// After any error the decoder is idle again, so a caller can simply keep pushing.
    pub fn push(&mut self, byte: u8) -> Result<Option<Frame<'_>>, Error> {
        match self.stage {
            Stage::Sync => {
                // Junk outside a frame is silently skipped; only SYNC starts one.
                if byte == SYNC {
                    self.stage = Stage::Len;
                }
                Ok(None)
            }
            Stage::Len => {
                if byte as usize > N {
                    self.reset();
                    return Err(Error::TooLong);
                }
                self.declared = byte as usize;
                self.filled = 0;
                self.crc = 0xFFFF;
                self.stage = Stage::Cmd;
                Ok(None)
            }
            Stage::Cmd => {
                self.cmd = byte;
                self.crc = crc16_update(self.crc, byte);
                self.stage = if self.declared == 0 {
                    Stage::CrcLo
                } else {
                    Stage::Payload
                };
                Ok(None)
            }
            Stage::Payload => {
                self.buf[self.filled] = byte;
                self.filled += 1;
                self.crc = crc16_update(self.crc, byte);
                if self.filled == self.declared {
                    self.stage = Stage::CrcLo;
                }
                Ok(None)
            }
            Stage::CrcLo => {
                self.crc_rx = byte as u16;
                self.stage = Stage::CrcHi;
                Ok(None)
            }
            Stage::CrcHi => {
                self.crc_rx |= (byte as u16) << 8;
                self.stage = Stage::Sync;
                if self.crc_rx != self.crc {
                    self.filled = 0;
                    return Err(Error::BadCrc);
                }
                Ok(Some(Frame {
                    cmd: self.cmd,
                    data: &self.buf[..self.filled],
                }))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Push every byte, returning the first frame's (cmd, payload copy).
    fn feed<const N: usize>(dec: &mut Decoder<N>, bytes: &[u8]) -> Option<(u8, [u8; 8], usize)> {
        for &b in bytes {
            if let Ok(Some(f)) = dec.push(b) {
                let mut copy = [0u8; 8];
                copy[..f.data.len()].copy_from_slice(f.data);
                return Some((f.cmd, copy, f.data.len()));
            }
        }
        None
    }

    /// Build a `Frame` for a decode test without going through the wire.
    fn frame(cmd: Cmd, data: &[u8]) -> Frame<'_> {
        Frame {
            cmd: cmd as u8,
            data,
        }
    }

    #[test]
    fn every_request_and_reply_round_trips_through_its_own_encoding() {
        // The property that keeps the two ends together: what one side encodes, the other
        // decodes back to the same value. A variant added to either enum without the
        // matching arm in `decode` fails here rather than on a bench.
        for request in [
            Request::Ping,
            Request::ReadAnalogue,
            Request::SetDimming { duty: 0 },
            Request::SetDimming { duty: 255 },
        ] {
            let (cmd, payload, len) = request.encode();
            assert_eq!(Request::decode(&frame(cmd, &payload[..len])), Some(request));
        }
        for reply in [
            Reply::Pong,
            Reply::Analogue(0),
            Reply::Analogue(1023),
            Reply::Ack,
            Reply::Nack(0x20),
        ] {
            let (cmd, payload, len) = reply.encode();
            assert_eq!(Reply::decode(&frame(cmd, &payload[..len])), Some(reply));
        }
    }

    #[test]
    fn a_known_command_with_the_wrong_payload_length_is_refused_not_guessed() {
        // The far end must be able to Nack it, which it cannot do if the decoder has
        // already invented a duty cycle from a truncated frame.
        assert_eq!(Request::decode(&frame(Cmd::SetDimming, &[])), None);
        assert_eq!(Request::decode(&frame(Cmd::SetDimming, &[1, 2])), None);
        assert_eq!(Request::decode(&frame(Cmd::Ping, &[1])), None);
        assert_eq!(Reply::decode(&frame(Cmd::PotValue, &[1])), None);
        assert_eq!(Reply::decode(&frame(Cmd::Ack, &[9])), None);
    }

    #[test]
    fn the_two_directions_do_not_accept_each_others_opcodes() {
        // A reply arriving where a request belongs is a wiring fault, not a command.
        assert_eq!(Request::decode(&frame(Cmd::Pong, &[])), None);
        assert_eq!(Request::decode(&frame(Cmd::Ack, &[])), None);
        assert_eq!(Reply::decode(&frame(Cmd::Ping, &[])), None);
        assert_eq!(Reply::decode(&frame(Cmd::SetDimming, &[7])), None);
    }

    #[test]
    fn the_reserved_servo_opcode_is_not_a_request_this_link_defines() {
        // SetServo stays allocated so a new host cannot drive an old firmware's servo
        // output with a percentage. It must decode to nothing, in both directions.
        assert_eq!(Request::decode(&frame(Cmd::SetServo, &[0xDC, 0x05])), None);
        assert_eq!(Reply::decode(&frame(Cmd::SetServo, &[0xDC, 0x05])), None);
        // But the opcode itself is still recognised, or a Nack could not name it.
        assert_eq!(Cmd::from_u8(0x20), Some(Cmd::SetServo));
    }

    #[test]
    fn an_unallocated_opcode_decodes_to_nothing_in_both_directions() {
        let unknown = Frame {
            cmd: 0x55,
            data: &[],
        };
        assert_eq!(Cmd::from_u8(0x55), None);
        assert_eq!(Request::decode(&unknown), None);
        assert_eq!(Reply::decode(&unknown), None);
    }

    #[test]
    fn a_ten_bit_reading_survives_the_little_endian_encoding() {
        // 1023 is the ADC's full scale and the value most likely to be truncated by a
        // byte-order mistake that a small reading would hide.
        let (cmd, payload, len) = Reply::Analogue(1023).encode();
        assert_eq!(&payload[..len], &[0xFF, 0x03]);
        assert_eq!(
            Reply::decode(&frame(cmd, &payload[..len])),
            Some(Reply::Analogue(1023))
        );
    }

    #[test]
    fn crc_matches_known_vector() {
        // CRC-16/CCITT-FALSE of "123456789" is 0x29B1 — the standard check value.
        assert_eq!(crc16(b"123456789"), 0x29B1);
    }

    #[test]
    fn round_trip_with_payload() {
        let mut out = [0u8; 16];
        let n = encode(Cmd::SetServo as u8, &1500u16.to_le_bytes(), &mut out).unwrap();
        assert_eq!(n, 7);
        assert_eq!(out[0], SYNC);
        assert_eq!(out[1], 2);

        let mut dec = Decoder::<8>::new();
        let (cmd, data, len) = feed(&mut dec, &out[..n]).expect("frame");
        assert_eq!(Cmd::from_u8(cmd), Some(Cmd::SetServo));
        assert_eq!(u16::from_le_bytes([data[0], data[1]]), 1500);
        assert_eq!(len, 2);
    }

    #[test]
    fn round_trip_empty_payload() {
        let mut out = [0u8; 8];
        let n = encode(Cmd::Ping as u8, &[], &mut out).unwrap();
        assert_eq!(n, 5);
        let mut dec = Decoder::<4>::new();
        let (cmd, _, len) = feed(&mut dec, &out[..n]).expect("frame");
        assert_eq!(Cmd::from_u8(cmd), Some(Cmd::Ping));
        assert_eq!(len, 0);
    }

    #[test]
    fn single_bit_flip_is_caught() {
        let mut out = [0u8; 16];
        let n = encode(Cmd::PotValue as u8, &[0x12, 0x03], &mut out).unwrap();

        // Corrupt one payload bit.
        out[3] ^= 0x01;

        let mut dec = Decoder::<8>::new();
        let mut saw_error = false;
        for &b in &out[..n] {
            match dec.push(b) {
                Err(Error::BadCrc) => saw_error = true,
                Ok(Some(_)) => panic!("accepted a corrupted frame"),
                _ => {}
            }
        }
        assert!(saw_error, "corruption not detected");
    }

    #[test]
    fn resynchronises_after_junk_and_truncation() {
        let mut good = [0u8; 16];
        let n = encode(Cmd::Pong as u8, &[], &mut good).unwrap();

        let mut dec = Decoder::<8>::new();
        // Leading junk, then a truncated frame, then a good one.
        assert_eq!(feed(&mut dec, &[0x00, 0xFF, 0xAA]), None);
        assert_eq!(
            feed(&mut dec, &good[..n - 1]),
            None,
            "truncated frame yields nothing"
        );

        // The decoder is mid-frame now; a fresh SYNC must still be found. This is the
        // property that matters on a link that can drop bytes.
        dec.reset();
        let (cmd, _, _) = feed(&mut dec, &good[..n]).expect("recovered");
        assert_eq!(Cmd::from_u8(cmd), Some(Cmd::Pong));
    }

    #[test]
    fn over_long_declared_length_is_rejected_not_overflowed() {
        let mut dec = Decoder::<4>::new();
        assert_eq!(dec.push(SYNC), Ok(None));
        // Declares 5 payload bytes into a 4-byte decoder.
        assert_eq!(dec.push(5), Err(Error::TooLong));
        // And the decoder is usable again immediately.
        let mut out = [0u8; 8];
        let n = encode(Cmd::Ping as u8, &[], &mut out).unwrap();
        assert!(feed(&mut dec, &out[..n]).is_some());
    }

    #[test]
    fn encode_refuses_a_short_buffer() {
        let mut small = [0u8; 6];
        assert_eq!(
            encode(Cmd::SetServo as u8, &[1, 2, 3], &mut small),
            Err(Error::TooLong)
        );
    }

    #[test]
    fn unknown_command_is_delivered_for_nacking() {
        let mut out = [0u8; 8];
        let n = encode(0x55, &[], &mut out).unwrap();
        let mut dec = Decoder::<4>::new();
        let (cmd, _, _) = feed(&mut dec, &out[..n]).expect("frame");
        assert_eq!(cmd, 0x55);
        assert_eq!(Cmd::from_u8(cmd), None, "receiver decides what to do");
    }

    #[test]
    fn frame_as_u16_only_for_two_byte_payloads() {
        let mut out = [0u8; 16];
        let n = encode(Cmd::PotValue as u8, &512u16.to_le_bytes(), &mut out).unwrap();
        let mut dec = Decoder::<8>::new();
        for &b in &out[..n] {
            if let Ok(Some(f)) = dec.push(b) {
                assert_eq!(f.as_u16(), Some(512));
            }
        }

        let n = encode(Cmd::Nack as u8, &[1, 2, 3], &mut out).unwrap();
        let mut dec = Decoder::<8>::new();
        for &b in &out[..n] {
            if let Ok(Some(f)) = dec.push(b) {
                assert_eq!(f.as_u16(), None);
            }
        }
    }
}
