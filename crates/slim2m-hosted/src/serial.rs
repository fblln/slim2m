//! The host end of the Uno serial link, presented to the data model as a
//! [`LampDriver`](slim2m_core::smartcity::LampDriver).
//!
//! `/3416/0/1` Command is written by a server, mapped to a duty cycle by the
//! [`DimmingCurve`](slim2m_core::smartcity::DimmingCurve) in the core, and arrives here as
//! a single byte to put on the wire. Nothing in this file knows what a percentage is,
//! which is the point: calibration lives in one place and the link stays a link.
//!
//! # Opening the port
//!
//! [`SerialLamp`] takes anything that reads and writes bytes, not a port it opened
//! itself. Configuring a tty — baud rate, raw mode, `VMIN`/`VTIME` — needs `termios`,
//! which means either `unsafe` (forbidden in this crate) or a serial-port dependency for
//! four `ioctl`s. The application already owns that decision; on Linux and macOS,
//!
//! ```sh
//! stty -F /dev/ttyUSB0 57600 raw -echo min 0 time 5
//! ```
//!
//! then `File::open` is enough, and the `time 5` is what makes a silent device return a
//! zero-length read instead of blocking forever.

use std::io::{Read, Write};

use slim2m_core::smartcity::LampDriver;
use slim2m_core::Error;
use slim2m_uno::{encode, Decoder, Reply, Request};

/// Bytes read without completing a frame before the exchange is abandoned.
///
/// A bound rather than a timeout: this crate cannot set one on an arbitrary `Read`, and
/// an unbounded loop against a chattering CH340 would hang the client's event loop rather
/// than fail it. Sixteen bytes is twice the longest reply, so a frame that has been
/// resynchronised past one burst of noise still completes.
const MAX_READ_BYTES: usize = 16;

/// The Uno, as far as the data model is concerned.
///
/// Owns the framing state, not the port: `port` is borrowed from whatever the application
/// opened.
pub struct SerialLamp<T: Read + Write> {
    port: T,
    decoder: Decoder<8>,
}

impl<T: Read + Write> SerialLamp<T> {
    /// Drive the lamp on the far end of `port`.
    pub fn new(port: T) -> Self {
        Self {
            port,
            decoder: Decoder::new(),
        }
    }

    /// The port, for an application that also wants to close or reconfigure it.
    pub fn port_mut(&mut self) -> &mut T {
        &mut self.port
    }

    /// Check that the far end is alive and speaking this protocol.
    pub fn ping(&mut self) -> Result<(), Error> {
        match self.exchange(Request::Ping)? {
            Reply::Pong => Ok(()),
            _ => Err(Error::Malformed),
        }
    }

    /// One 10-bit reading from the ambient-light divider.
    ///
    /// Raw ADC counts, not lux: converting them needs the divider's resistor values and
    /// the LDR's own curve, which are properties of the rig rather than of the link. A
    /// lux figure derived from an uncalibrated divider would be a number with a unit and
    /// no meaning.
    pub fn ambient(&mut self) -> Result<u16, Error> {
        match self.exchange(Request::ReadAnalogue)? {
            Reply::Analogue(counts) => Ok(counts),
            _ => Err(Error::Malformed),
        }
    }

    /// Send one request and collect the single reply that answers it.
    ///
    /// Both directions go through the shared codec's `Request`/`Reply` types, so a payload
    /// shape this end expects and the firmware does not send cannot compile apart — they
    /// are one definition, built for both targets.
    fn exchange(&mut self, request: Request) -> Result<Reply, Error> {
        let (cmd, payload, payload_len) = request.encode();
        let mut frame = [0u8; 8];
        let len = encode(cmd as u8, &payload[..payload_len], &mut frame)
            .map_err(|_| Error::BufferTooSmall)?;
        self.port
            .write_all(&frame[..len])
            .map_err(|_| Error::ResourceUnavailable)?;
        self.port.flush().map_err(|_| Error::ResourceUnavailable)?;

        // Start clean: a half-frame left by a previous timeout must not be completed by
        // this exchange's reply, which would splice two answers into one.
        self.decoder.reset();
        let mut byte = [0u8; 1];
        for _ in 0..MAX_READ_BYTES {
            match self.port.read(&mut byte) {
                // A zero-length read is the configured tty timeout, not end of stream:
                // the device is silent, so give up on this exchange rather than spin.
                Ok(0) => return Err(Error::ResourceUnavailable),
                Ok(_) => {}
                Err(_) => return Err(Error::ResourceUnavailable),
            }
            // A corrupted frame is dropped by the decoder — bad CRC, or a length beyond
            // the buffer — and the loop keeps reading. It is never delivered half-parsed.
            let Ok(Some(frame)) = self.decoder.push(byte[0]) else {
                continue;
            };
            // A frame that is not a reply this link defines, or a known reply with the
            // wrong payload length, is malformed rather than something to interpret.
            return match Reply::decode(&frame).ok_or(Error::Malformed)? {
                // The far end refused. Distinct from a malformed answer, because it means
                // the link works and the command does not — an old firmware, usually.
                Reply::Nack(_) => Err(Error::NotAllowed),
                reply => Ok(reply),
            };
        }
        Err(Error::ResourceUnavailable)
    }
}

impl<T: Read + Write> LampDriver for SerialLamp<T> {
    fn set_duty(&mut self, duty: u16) -> Result<(), Error> {
        // The link carries one byte, so a curve configured past 8-bit full scale is a
        // configuration error and is refused rather than wrapped into a dim lamp.
        let duty = u8::try_from(duty).map_err(|_| Error::Malformed)?;
        match self.exchange(Request::SetDimming { duty })? {
            Reply::Ack => Ok(()),
            _ => Err(Error::Malformed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use slim2m_core::model::{Object, ResourceValue};
    use slim2m_core::smartcity::{DimmingCurve, OutdoorLampController};
    use slim2m_core::Path;
    use slim2m_uno::{Cmd, SYNC};

    /// An in-process Uno running the same command handling as the firmware's main loop.
    ///
    /// The point is the *frame format*: this decodes with the same [`Decoder`] the AVR
    /// binary does and replies with the same [`encode`], so a change to either end that
    /// the other did not follow fails here rather than on a bench (`task-074` AC#3).
    #[derive(Default)]
    struct FakeUno {
        duty: u8,
        ambient: u16,
        decoder: Decoder<8>,
        outbox: Vec<u8>,
        read_at: usize,
        corrupt_next_reply: bool,
        silent: bool,
    }

    impl Write for FakeUno {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            for &byte in buf {
                let Ok(Some(frame)) = self.decoder.push(byte) else {
                    continue;
                };
                // The same dispatch the AVR firmware's main loop runs, through the same
                // shared types. That is what makes this fake evidence about the wire
                // format rather than about itself.
                let answer = match Request::decode(&frame) {
                    Some(Request::Ping) => Reply::Pong,
                    Some(Request::ReadAnalogue) => Reply::Analogue(self.ambient),
                    Some(Request::SetDimming { duty }) => {
                        self.duty = duty;
                        Reply::Ack
                    }
                    None => Reply::Nack(frame.cmd),
                };
                let (cmd, payload, payload_len) = answer.encode();
                let mut reply = [0u8; 16];
                let len = encode(cmd as u8, &payload[..payload_len], &mut reply).unwrap();
                if self.corrupt_next_reply {
                    // Flip a payload bit after the CRC was computed: exactly what a
                    // marginal USB-serial adapter does, and invisible to a checksum-free
                    // reader.
                    reply[2] ^= 0x01;
                }
                if !self.silent {
                    self.outbox.extend_from_slice(&reply[..len]);
                }
            }
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Read for FakeUno {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.read_at >= self.outbox.len() {
                // The zero-length read a tty with `VTIME` set produces when nothing came.
                return Ok(0);
            }
            buf[0] = self.outbox[self.read_at];
            self.read_at += 1;
            Ok(1)
        }
    }

    #[test]
    fn an_object_write_changes_the_lamps_brightness_over_the_link() {
        let mut lamp = SerialLamp::new(FakeUno {
            ambient: 512,
            ..FakeUno::default()
        });
        {
            // The full path a server takes: Write /3416/0/1, through the dimming curve,
            // onto the wire, into the far end's PWM register.
            let mut controller =
                OutdoorLampController::new(&mut lamp, DimmingCurve::EIGHT_BIT_LINEAR);
            controller
                .write(Path::parse("/3416/0/1").unwrap(), ResourceValue::Int(50))
                .unwrap();
            assert_eq!(
                controller.read(Path::parse("/3416/0/3").unwrap()).unwrap(),
                ResourceValue::Int(50)
            );
        }
        assert_eq!(lamp.port_mut().duty, 127);
    }

    #[test]
    fn an_object_read_reflects_the_ambient_sensor() {
        let mut lamp = SerialLamp::new(FakeUno {
            ambient: 731,
            ..FakeUno::default()
        });
        assert_eq!(lamp.ambient().unwrap(), 731);
        lamp.ping().expect("the far end must answer a ping");
    }

    #[test]
    fn a_corrupted_frame_is_dropped_rather_than_misparsed() {
        let mut lamp = SerialLamp::new(FakeUno {
            ambient: 731,
            corrupt_next_reply: true,
            ..FakeUno::default()
        });
        // The reading must not arrive mangled. Failing the exchange is the correct answer;
        // returning some other number would be the bug this test exists for.
        assert_eq!(lamp.ambient(), Err(Error::ResourceUnavailable));
    }

    #[test]
    fn a_silent_far_end_fails_the_exchange_rather_than_blocking() {
        let mut lamp = SerialLamp::new(FakeUno {
            silent: true,
            ..FakeUno::default()
        });
        assert_eq!(lamp.set_duty(128), Err(Error::ResourceUnavailable));
    }

    #[test]
    fn a_command_the_far_end_does_not_know_is_a_refusal_not_a_success() {
        let mut lamp = SerialLamp::new(FakeUno::default());
        // SetServo is reserved and unimplemented, which is what makes it the right probe
        // for an old firmware meeting a new host.
        let mut frame = [0u8; 8];
        let len = encode(Cmd::SetServo as u8, &1500u16.to_le_bytes(), &mut frame).unwrap();
        lamp.port_mut().write_all(&frame[..len]).unwrap();
        let mut reply = [0u8; 8];
        let mut read = 0;
        while let Ok(n) = lamp.port_mut().read(&mut reply[read..read + 1]) {
            if n == 0 {
                break;
            }
            read += n;
        }
        assert_eq!(reply[0], SYNC);
        assert_eq!(reply[2], Cmd::Nack as u8);
        assert_eq!(reply[3], Cmd::SetServo as u8);
    }

    #[test]
    fn a_curve_configured_past_eight_bit_full_scale_is_refused() {
        let mut lamp = SerialLamp::new(FakeUno::default());
        assert_eq!(lamp.set_duty(4095), Err(Error::Malformed));
    }
}
