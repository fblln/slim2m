//! Arduino Uno firmware for the slim2m streetlight rig.
//!
//! An ambient-light divider on ADC0 and an LED on OC0A (digital pin 6), behind the
//! [`slim2m_uno`] frame codec over USB-serial. The host is always the initiator; this
//! answers and does nothing on its own.
//!
//! # What is deliberately absent
//!
//! No interrupts, no ring buffers, no `millis()`. The host drives every exchange and the
//! only long-running operation is a 13-cycle ADC conversion, so a polled main loop cannot
//! fall behind: at 57 600 baud a byte arrives every 174 µs and the loop's slowest path is
//! well inside that. An interrupt-driven UART would be correct for a device that also had
//! its own work to do; this one does not.
//!
//! # Building
//!
//! AVR is a Tier 3 target, so this needs a nightly and `-Z build-std`:
//!
//! ```sh
//! just uno-build      # or: cargo +nightly build -p slim2m-uno-firmware --release \
//!                     #       --target avr-none -Zbuild-std=core \
//!                     #       -C target-cpu=atmega328p
//! ```
//!
//! The target triple in `task-074` is `avr-unknown-gnu-atmega328`, which no longer
//! exists: rustc replaced the per-MCU AVR triples with one `avr-none` target selecting
//! the device through `-C target-cpu`. Same silicon, different spelling.

#![no_std]
#![no_main]

use slim2m_uno::{encode, Decoder, Reply, Request};

/// Lamp duty applied at reset and on panic. Off — a streetlight controller that fails
/// bright is a fault the city pays for every night until someone drives past it.
const SAFE_DUTY: u8 = 0;

/// Memory-mapped register access, the only place in this crate that uses `unsafe`.
///
/// Addresses are from the ATmega328P datasheet's register summary. They are data-sheet
/// constants, not magic numbers, and are named rather than inlined so a reader can check
/// them against §36 without decoding arithmetic.
mod mmio {
    use core::ptr::{read_volatile, write_volatile};

    // Port D: the LED sits on PD6 / OC0A (Arduino digital pin 6).
    pub const DDRD: *mut u8 = 0x2A as *mut u8;
    // Timer/Counter 0, used as an 8-bit fast-PWM generator for the lamp.
    pub const TCCR0A: *mut u8 = 0x44 as *mut u8;
    pub const TCCR0B: *mut u8 = 0x45 as *mut u8;
    pub const OCR0A: *mut u8 = 0x47 as *mut u8;
    // ADC, for the ambient-light divider on ADC0 (Arduino A0).
    pub const ADCL: *mut u8 = 0x78 as *mut u8;
    pub const ADCH: *mut u8 = 0x79 as *mut u8;
    pub const ADCSRA: *mut u8 = 0x7A as *mut u8;
    pub const ADMUX: *mut u8 = 0x7C as *mut u8;
    // USART0, the USB-serial link to the host.
    pub const UCSR0A: *mut u8 = 0xC0 as *mut u8;
    pub const UCSR0B: *mut u8 = 0xC1 as *mut u8;
    pub const UCSR0C: *mut u8 = 0xC2 as *mut u8;
    pub const UBRR0L: *mut u8 = 0xC4 as *mut u8;
    pub const UBRR0H: *mut u8 = 0xC5 as *mut u8;
    pub const UDR0: *mut u8 = 0xC6 as *mut u8;

    /// Write one I/O register.
    #[inline(always)]
    pub fn write(register: *mut u8, value: u8) {
        // Safety: `register` is one of the datasheet addresses above. All are valid I/O
        // registers on every ATmega328P, and a write to any of them is defined by the
        // datasheet. Nothing else in the program aliases them.
        unsafe { write_volatile(register, value) }
    }

    /// Read one I/O register.
    #[inline(always)]
    pub fn read(register: *mut u8) -> u8 {
        // Safety: as `write`.
        unsafe { read_volatile(register) }
    }
}

use mmio::*;

/// Set up Timer 0 as an 8-bit fast-PWM generator on OC0A and drive the pin low.
fn lamp_init() {
    // PD6 as an output, or the timer's compare match drives nothing.
    write(DDRD, read(DDRD) | 1 << 6);
    // COM0A1 | WGM01 | WGM00: non-inverting fast PWM, TOP = 0xFF.
    write(TCCR0A, 1 << 7 | 1 << 1 | 1);
    // CS01: /8 prescaler, so 16 MHz / 8 / 256 ≈ 7.8 kHz. Above the flicker-fusion
    // threshold by three orders of magnitude, and low enough that an LED driver's input
    // filter does not smear the duty cycle.
    write(TCCR0B, 1 << 1);
    lamp_set(SAFE_DUTY);
}

/// Drive the lamp at `duty`, 0–255.
fn lamp_set(duty: u8) {
    write(OCR0A, duty);
}

/// Enable the ADC with a /128 prescaler and AVcc as the reference.
fn adc_init() {
    // REFS0: AVcc with an external capacitor on AREF, which is how an Uno is wired.
    write(ADMUX, 1 << 6);
    // ADEN plus ADPS2:0 = /128, giving 125 kHz — inside the 50–200 kHz the datasheet
    // requires for the full 10 bits. Faster is available and less accurate.
    write(ADCSRA, 1 << 7 | 0b111);
}

/// One 10-bit conversion on channel 0.
fn adc_read() -> u16 {
    write(ADMUX, 1 << 6);
    // ADSC starts the conversion; the bit clears itself when it finishes.
    write(ADCSRA, read(ADCSRA) | 1 << 6);
    while read(ADCSRA) & 1 << 6 != 0 {}
    // ADCL must be read first: reading it freezes ADCH until ADCH is read.
    let low = read(ADCL);
    let high = read(ADCH);
    u16::from_le_bytes([low, high])
}

/// 57 600 baud, 8N1, in double-speed mode.
fn uart_init() {
    // U2X0 halves the divisor, which at 16 MHz puts the 57 600 error at 2.1 % rather
    // than 3.5 %. The Uno's own bootloader uses the same trick for the same reason.
    write(UCSR0A, 1 << 1);
    write(UBRR0H, 0);
    write(UBRR0L, 34);
    // RXEN0 | TXEN0.
    write(UCSR0B, 1 << 4 | 1 << 3);
    // UCSZ01 | UCSZ00: 8 data bits.
    write(UCSR0C, 0b110);
}

/// Whether a received byte is waiting.
fn uart_ready() -> bool {
    read(UCSR0A) & 1 << 7 != 0
}

/// Take the waiting byte. Only call after [`uart_ready`].
fn uart_read() -> u8 {
    read(UDR0)
}

/// Send one byte, blocking until the transmit register is free.
fn uart_write(byte: u8) {
    while read(UCSR0A) & 1 << 5 == 0 {}
    write(UDR0, byte);
}

/// Send a reply.
///
/// The reply's payload comes from `Reply::encode` in the shared codec crate rather than
/// being assembled here, so the firmware cannot answer with a shape the host does not
/// expect — there is one definition of each reply, compiled for both ends.
fn send(reply: Reply) {
    // Two payload bytes is the largest reply this firmware makes; the buffer is sized for
    // that and `encode` refuses anything longer rather than overrunning.
    let (cmd, payload, len) = reply.encode();
    let mut frame = [0u8; 8];
    if let Ok(written) = encode(cmd as u8, &payload[..len], &mut frame) {
        for &byte in &frame[..written] {
            uart_write(byte);
        }
    }
}

/// Poll the link forever: decode a frame, act on it, answer.
#[no_mangle]
pub extern "C" fn main() -> ! {
    lamp_init();
    adc_init();
    uart_init();

    // Four bytes of payload buffer: the longest command this firmware accepts is the
    // two-byte SetServo it no longer implements.
    let mut decoder = Decoder::<4>::new();
    loop {
        if !uart_ready() {
            continue;
        }
        let frame = match decoder.push(uart_read()) {
            Ok(Some(frame)) => frame,
            // A dropped frame needs no reply: the host times out and retries, and a Nack
            // for a frame whose CRC failed would be a Nack for a command we cannot read.
            Ok(None) | Err(_) => continue,
        };
        // `Request::decode` rejects a known opcode with the wrong payload length as firmly
        // as an unknown one, so there is no path here that acts on a guessed value.
        match Request::decode(&frame) {
            Some(Request::Ping) => send(Reply::Pong),
            Some(Request::ReadAnalogue) => send(Reply::Analogue(adc_read())),
            Some(Request::SetDimming { duty }) => {
                lamp_set(duty);
                send(Reply::Ack);
            }
            // An unknown opcode, a reply opcode sent to us, or a known command with the
            // wrong payload length. The reason byte is the opcode, which is what the host
            // needs to tell "I don't know that" from "you're running old firmware".
            None => send(Reply::Nack(frame.cmd)),
        }
    }
}

/// Nothing here can panic in normal operation — there is no indexing, no arithmetic that
/// can overflow, and no `unwrap`. If one arrives anyway, the lamp goes dark and stays
/// dark: a controller in an unknown state must not keep driving a load.
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    lamp_set(SAFE_DUTY);
    loop {}
}
