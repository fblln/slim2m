//! Fixed-capacity text rendered from a value, for the `/3454` string arrays.

/// Capacity of a rendered label.
///
/// The longest thing that can be rendered is a sun anchor with a full-day offset —
/// `"sunrise-1440m"`, 13 bytes. Sixteen leaves room and keeps the struct a tidy size.
const CAPACITY: usize = 16;

/// A short piece of text derived from a value, stored inline.
///
/// # Why this exists rather than a `&'a str`
///
/// `/3454/0/4` Time Input Array and `/3454/0/5` Time Output Array are the human-readable
/// rendering of a program's rules. The obvious design has the caller supply them as
/// borrowed strings alongside the rule — and then nothing whatsoever stops
/// `TimeAnchor::Sunset { offset_s: -900 }` from being labelled `"noon"`. The object would
/// report one program and the lamp would run another, and no test that reads the object
/// could tell.
///
/// Deriving the label from the rule removes the second source of truth. That needs
/// somewhere to put the derived bytes, and the core owns no buffers for *payloads*
/// (`AGENTS.md` invariant 2) — but this is not a payload. It is bounded, immutable,
/// derived-at-construction identity data, the same class as the two-byte binding field in
/// `objects::ProvisionedServer`. Sixteen bytes per rule is the price of the arrays not
/// being able to lie.
///
/// # Why not `core::fmt`
///
/// `write!` into a buffer would be shorter and costs 1.5–3 kB of `core::fmt` machinery on
/// AVR (`AGENTS.md` invariant 4). The renderers below are `const fn` byte arithmetic, so
/// a program table in flash is formatted at compile time and costs nothing at run time.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Label {
    bytes: [u8; CAPACITY],
    len: u8,
}

impl Label {
    /// An empty label. Only used as the array-fill value while building.
    const EMPTY: Label = Label {
        bytes: [0; CAPACITY],
        len: 0,
    };

    /// The rendered text.
    ///
    /// Every constructor writes ASCII, so the `from_utf8` cannot fail; it is written as an
    /// `unwrap_or` rather than an `expect` because the core has no formatting machinery to
    /// build a panic message with, and an empty label is a visible symptom rather than a
    /// crash on a streetlight.
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.bytes[..self.len as usize]).unwrap_or_default()
    }

    /// Append one byte, ignoring overflow.
    ///
    /// Overflow cannot happen: `CAPACITY` is 16 and the longest render is 13 bytes, which
    /// `the_longest_renderable_label_fits` pins. Silently dropping is still the right
    /// failure, because the alternative in a `const fn` is a panic in a streetlight.
    const fn push(mut self, byte: u8) -> Label {
        if (self.len as usize) < CAPACITY {
            self.bytes[self.len as usize] = byte;
            self.len += 1;
        }
        self
    }

    /// Append an ASCII string.
    const fn push_str(mut self, text: &str) -> Label {
        let bytes = text.as_bytes();
        let mut index = 0;
        while index < bytes.len() {
            self = self.push(bytes[index]);
            index += 1;
        }
        self
    }

    /// Append a decimal number, without `core::fmt`.
    const fn push_u32(mut self, value: u32) -> Label {
        // Rendered least-significant digit first into a scratch array, then reversed —
        // the standard trick, and the reason it is spelled out is that there is no
        // `itoa` in a `const fn`.
        let mut digits = [0u8; 10];
        let mut count = 0;
        let mut remaining = value;
        loop {
            digits[count] = b'0' + (remaining % 10) as u8;
            remaining /= 10;
            count += 1;
            if remaining == 0 {
                break;
            }
        }
        while count > 0 {
            count -= 1;
            self = self.push(digits[count]);
        }
        self
    }

    /// Append a zero-padded two-digit number, for clock times.
    const fn push_two_digits(self, value: u32) -> Label {
        let value = value % 100;
        self.push(b'0' + (value / 10) as u8)
            .push(b'0' + (value % 10) as u8)
    }

    /// A decimal number on its own — the Time Output Array rendering of a command.
    pub(super) const fn decimal(value: u32) -> Label {
        Label::EMPTY.push_u32(value)
    }

    /// `HH:MM`, or `HH:MM:SS` when the seconds are significant.
    pub(super) const fn clock(after_midnight_s: u32) -> Label {
        let label = Label::EMPTY
            .push_two_digits(after_midnight_s / 3600)
            .push(b':')
            .push_two_digits(after_midnight_s % 3600 / 60);
        let seconds = after_midnight_s % 60;
        if seconds == 0 {
            return label;
        }
        label.push(b':').push_two_digits(seconds)
    }

    /// `sunset`, `sunset+15m`, `sunset-90s`.
    ///
    /// Minutes when the offset divides evenly, seconds otherwise, so the common case reads
    /// the way an operator would write it and the uncommon case stays exact.
    pub(super) const fn anchored(base: &str, offset_s: i32) -> Label {
        let label = Label::EMPTY.push_str(base);
        if offset_s == 0 {
            return label;
        }
        let label = label.push(if offset_s < 0 { b'-' } else { b'+' });
        let magnitude = offset_s.unsigned_abs();
        if magnitude.is_multiple_of(60) {
            return label.push_u32(magnitude / 60).push(b'm');
        }
        label.push_u32(magnitude).push(b's')
    }
}

impl core::fmt::Debug for Label {
    /// Present as the text it renders, so an assertion failure is readable.
    ///
    /// `core::fmt` is forbidden in the core's *implementation* (`AGENTS.md` invariant 4)
    /// because it costs kilobytes on AVR. A `Debug` impl costs nothing unless something
    /// formats the value, which only tests do — the same reason `Error` derives `Debug`.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimals_render_without_core_fmt() {
        assert_eq!(Label::decimal(0).as_str(), "0");
        assert_eq!(Label::decimal(7).as_str(), "7");
        assert_eq!(Label::decimal(40).as_str(), "40");
        assert_eq!(Label::decimal(100).as_str(), "100");
    }

    #[test]
    fn clock_times_are_zero_padded_and_drop_insignificant_seconds() {
        assert_eq!(Label::clock(0).as_str(), "00:00");
        assert_eq!(Label::clock(9 * 3600 + 5 * 60).as_str(), "09:05");
        assert_eq!(Label::clock(23 * 3600 + 59 * 60).as_str(), "23:59");
        assert_eq!(Label::clock(23 * 3600 + 59 * 60 + 30).as_str(), "23:59:30");
    }

    #[test]
    fn sun_anchors_render_their_offset_in_the_larger_exact_unit() {
        assert_eq!(Label::anchored("sunset", 0).as_str(), "sunset");
        assert_eq!(Label::anchored("sunset", -900).as_str(), "sunset-15m");
        assert_eq!(Label::anchored("sunrise", 900).as_str(), "sunrise+15m");
        // Not a whole minute, so seconds — exact rather than rounded.
        assert_eq!(Label::anchored("sunrise", 90).as_str(), "sunrise+90s");
        assert_eq!(Label::anchored("sunset", -1).as_str(), "sunset-1s");
    }

    #[test]
    fn the_longest_renderable_label_fits() {
        // A full day either side of the anchor is the widest render the type can be asked
        // for, and it is what CAPACITY is sized against. If this fails, `push` has started
        // truncating silently.
        let widest = Label::anchored("sunrise", -86_400);
        assert_eq!(widest.as_str(), "sunrise-1440m");
        assert!(widest.as_str().len() <= CAPACITY);
        // The seconds form of the same magnitude is the other candidate.
        let seconds = Label::anchored("sunrise", -86_399);
        assert_eq!(seconds.as_str(), "sunrise-86399s");
        assert!(seconds.as_str().len() <= CAPACITY);
    }

    #[test]
    fn labels_render_at_compile_time() {
        // The point of the const fns: a program table in flash costs no run-time work.
        const LABEL: Label = Label::anchored("sunset", -900);
        assert_eq!(LABEL.as_str(), "sunset-15m");
    }

    #[test]
    fn debug_shows_the_text_rather_than_the_backing_bytes() {
        extern crate std;
        assert_eq!(std::format!("{:?}", Label::decimal(42)), "42");
    }
}
