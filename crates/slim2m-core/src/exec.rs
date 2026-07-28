//! Execute arguments (Core 1.2.2 §6.3.5).
//!
//! Execute is the one operation that carries a bespoke payload grammar rather than one of
//! the data formats:
//!
//! ```text
//! arglist = arg *( "," arg )
//! arg     = DIGIT / DIGIT "=" "'" *CHAR "'"
//! DIGIT   = "0" / "1" / … / "9"
//! CHAR    = "!" / %x23-26 / %x28-5B / %x5D-7E
//! ```
//!
//! So an argument is a single digit, optionally with a single-quoted string value, and
//! *"each DIGIT MUST appear at most once"* — which caps an argument list at ten entries and
//! makes a fixed-size parse result the natural representation.
//!
//! Note what `CHAR` excludes: space (`%x20`), double quote (`%x22`), single quote (`%x27`)
//! and backslash (`%x5C`). The single quote is the terminator, so there is no escaping
//! mechanism and a value simply cannot contain one.

use crate::Error;

/// Maximum number of Execute arguments: one per decimal digit.
pub const MAX_ARGS: usize = 10;

/// A parsed Execute argument list.
///
/// Borrows the payload, so a value costs no copy. Distinguishes three states per digit:
/// absent, present without a value (`5`), and present with a value (`2='10.3'`).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Arguments<'a> {
    values: [Option<&'a str>; MAX_ARGS],
    present: u16,
}

impl<'a> Arguments<'a> {
    /// Parse an argument list.
    ///
    /// An empty payload yields an empty list rather than an error, because §6.3.5 makes
    /// arguments optional. Everything else is strict: a repeated digit, a missing quote, a
    /// character outside `CHAR`, or a stray separator is [`Error::Malformed`], which the
    /// request layer answers with 4.00.
    pub fn parse(payload: &'a str) -> Result<Arguments<'a>, Error> {
        let mut out = Arguments::default();
        let bytes = payload.as_bytes();
        let mut i = 0;

        // Scanned left to right rather than `split(',')`, because a comma is inside CHAR
        // (%x28-5B) and so is legal within a quoted value: `2='1,2'` is one argument.
        while i < bytes.len() {
            let digit = (bytes[i] as char).to_digit(10).ok_or(Error::Malformed)? as usize;
            i += 1;

            let value = if bytes.get(i) == Some(&b'=') {
                i += 1;
                if bytes.get(i) != Some(&b'\'') {
                    return Err(Error::Malformed);
                }
                i += 1;
                let start = i;
                // There is no escape mechanism, so the first quote ends the value.
                while i < bytes.len() && bytes[i] != b'\'' {
                    i += 1;
                }
                if i == bytes.len() {
                    return Err(Error::Malformed); // unterminated
                }
                let inner = &payload[start..i];
                if !inner.bytes().all(is_arg_char) {
                    return Err(Error::Malformed);
                }
                i += 1; // closing quote
                Some(inner)
            } else {
                None
            };

            if out.present & (1 << digit) != 0 {
                // "Each DIGIT MUST appear at most once."
                return Err(Error::Malformed);
            }
            out.present |= 1 << digit;
            out.values[digit] = value;

            if i < bytes.len() {
                if bytes[i] != b',' {
                    return Err(Error::Malformed); // junk between arguments
                }
                i += 1;
                if i == bytes.len() {
                    return Err(Error::Malformed); // trailing separator
                }
            }
        }
        Ok(out)
    }

    /// Whether argument `digit` was supplied at all.
    pub fn has(&self, digit: u8) -> bool {
        (digit as usize) < MAX_ARGS && self.present & (1 << digit) != 0
    }

    /// The value of argument `digit`.
    ///
    /// Three-way: `None` if the argument is absent, `Some(None)` if present without a
    /// value, `Some(Some(text))` if present with one. Collapsing the first two would make
    /// `5` and `5=''` indistinguishable, and they are not the same request.
    pub fn get(&self, digit: u8) -> Option<Option<&'a str>> {
        if self.has(digit) {
            Some(self.values[digit as usize])
        } else {
            None
        }
    }

    /// Number of arguments supplied.
    pub fn count(&self) -> usize {
        self.present.count_ones() as usize
    }

    /// Whether no arguments were supplied.
    pub fn is_empty(&self) -> bool {
        self.present == 0
    }

    /// Iterate the arguments present, ascending by digit.
    pub fn iter(&self) -> impl Iterator<Item = (u8, Option<&'a str>)> + '_ {
        (0..MAX_ARGS as u8).filter_map(move |d| self.get(d).map(|v| (d, v)))
    }
}

/// Whether a byte is permitted inside a quoted argument value.
///
/// The ABNF is `"!" / %x23-26 / %x28-5B / %x5D-7E`, which excludes space. **We accept
/// space anyway**, deliberately: §6.3.5's own example argument list is
///
/// ```text
/// 7,0=' <https://www.omaspecworks.org>'
/// ```
///
/// — note the space after the opening quote. The grammar and the example contradict each
/// other, and rejecting a value the specification itself presents as valid would fail
/// interop against any server that copied it. Everything the grammar excludes for
/// structural reasons (both quote characters, backslash) is still rejected.
fn is_arg_char(byte: u8) -> bool {
    matches!(byte, b'!' | 0x20 | 0x23..=0x26 | 0x28..=0x5B | 0x5D..=0x7E)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_payload_is_an_empty_list() {
        let args = Arguments::parse("").unwrap();
        assert!(args.is_empty());
        assert_eq!(args.count(), 0);
        assert!(!args.has(0));
        assert_eq!(args.get(0), None);
        assert_eq!(Arguments::default().count(), 0);
    }

    /// All four example lists from §6.3.5.
    #[test]
    fn parses_the_specs_examples() {
        let args = Arguments::parse("5").unwrap();
        assert_eq!(args.count(), 1);
        assert_eq!(args.get(5), Some(None), "present, no value");

        let args = Arguments::parse("2='10.3'").unwrap();
        assert_eq!(args.get(2), Some(Some("10.3")));

        let args = Arguments::parse("7,0=' <https://www.omaspecworks.org>'").unwrap();
        assert_eq!(args.get(7), Some(None));
        assert_eq!(
            args.get(0),
            Some(Some(" <https://www.omaspecworks.org>")),
            "the space is in the spec's own example despite the ABNF"
        );

        let args = Arguments::parse("0,1,2,3,4").unwrap();
        assert_eq!(args.count(), 5);
        for d in 0..5u8 {
            assert_eq!(args.get(d), Some(None));
        }
        assert!(!args.has(5));
    }

    #[test]
    fn distinguishes_no_value_from_empty_value() {
        assert_eq!(Arguments::parse("3").unwrap().get(3), Some(None));
        assert_eq!(Arguments::parse("3=''").unwrap().get(3), Some(Some("")));
    }

    #[test]
    fn each_digit_at_most_once() {
        assert_eq!(Arguments::parse("1,1"), Err(Error::Malformed));
        assert_eq!(Arguments::parse("1,2,1='x'"), Err(Error::Malformed));
        // Different digits are fine, in any order.
        assert_eq!(Arguments::parse("9,0").unwrap().count(), 2);
    }

    #[test]
    fn iteration_is_ordered_by_digit() {
        let args = Arguments::parse("9,0='a',4").unwrap();
        let mut seen = [0u8; 3];
        for (n, (digit, _)) in args.iter().enumerate() {
            seen[n] = digit;
        }
        assert_eq!(seen, [0, 4, 9], "ascending regardless of payload order");
    }

    #[test]
    fn rejects_structural_errors() {
        for bad in [
            "a",      // not a digit
            "10",     // two digits is two arguments, not the number ten
            "1=",     // missing quotes
            "1='x",   // unterminated
            "1=x'",   // missing opening quote
            "1=x",    // unquoted value
            "1,,2",   // empty field
            ",1",     // leading separator
            "1,",     // trailing separator
            "1='a'b", // trailing junk after the closing quote
        ] {
            assert_eq!(
                Arguments::parse(bad),
                Err(Error::Malformed),
                "accepted {bad:?}"
            );
        }
    }

    #[test]
    fn rejects_characters_the_grammar_excludes() {
        // A single quote cannot appear in a value: it terminates the value and there is no
        // escape mechanism. `1='a'b'` strips the outer quotes to `a'b`, which then fails
        // the character check — the quote is outside CHAR.
        assert_eq!(Arguments::parse("1='a'b'"), Err(Error::Malformed));
        // Double quote and backslash are outside CHAR.
        assert_eq!(Arguments::parse("1='a\"b'"), Err(Error::Malformed));
        assert_eq!(Arguments::parse("1='a\\b'"), Err(Error::Malformed));
        // Control characters too.
        assert_eq!(Arguments::parse("1='a\nb'"), Err(Error::Malformed));
    }

    #[test]
    fn accepts_the_full_permitted_character_range() {
        // One value containing every allowed printable byte, to pin the ranges.
        let mut buf = [0u8; 128];
        let mut n = 0;
        for byte in 0x20u8..=0x7E {
            if is_arg_char(byte) {
                buf[n] = byte;
                n += 1;
            }
        }
        let inner = core::str::from_utf8(&buf[..n]).unwrap();
        assert!(!inner.contains('\''), "quote must be excluded");
        assert!(!inner.contains('"'), "double quote must be excluded");
        assert!(!inner.contains('\\'), "backslash must be excluded");
        assert!(inner.contains(' '), "space accepted, see is_arg_char");
        assert!(inner.contains('!'));
        assert!(inner.contains('~'));

        // Round-trip it through the parser.
        let mut payload = [0u8; 140];
        payload[0] = b'4';
        payload[1] = b'=';
        payload[2] = b'\'';
        payload[3..3 + n].copy_from_slice(&buf[..n]);
        payload[3 + n] = b'\'';
        let text = core::str::from_utf8(&payload[..4 + n]).unwrap();
        let args = Arguments::parse(text).unwrap();
        assert_eq!(args.get(4), Some(Some(inner)));
    }

    #[test]
    fn all_ten_arguments_fit() {
        let args = Arguments::parse("0,1,2,3,4,5,6,7,8,9").unwrap();
        assert_eq!(args.count(), MAX_ARGS);
        // An eleventh is impossible: any digit is already taken.
        assert_eq!(
            Arguments::parse("0,1,2,3,4,5,6,7,8,9,0"),
            Err(Error::Malformed)
        );
    }
}
