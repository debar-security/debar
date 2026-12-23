const BASE: u64 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    BeforeIt,
    AfterItsSign,
    Inside,
    AfterIt,
    NoNumber,
}

#[derive(Debug, Clone, Copy)]
pub struct Number {
    step: Step,
    value: u64,
    is_alone: bool,
}

impl Number {
    pub const NONE_YET: Self = Self {
        step: Step::BeforeIt,
        value: 0,
        is_alone: true,
    };

    pub fn has_begun(self) -> bool {
        self.step != Step::BeforeIt
    }

    pub fn read(&mut self, text: &[u8]) {
        for byte in text {
            self.read_a_byte(*byte);
        }
    }

    pub fn as_the_reference_reads_it(self) -> Option<u64> {
        (matches!(self.step, Step::Inside | Step::AfterIt) && i64::try_from(self.value).is_ok())
            .then_some(self.value)
    }

    pub fn alone(self) -> Option<u64> {
        self.as_the_reference_reads_it().filter(|_| self.is_alone)
    }

    fn read_a_byte(&mut self, byte: u8) {
        let space = matches!(byte, b' ' | b'\t'..=b'\r');
        self.step = match (self.step, byte) {
            (Step::BeforeIt, _) if space => Step::BeforeIt,
            (Step::BeforeIt, b'+') => Step::AfterItsSign,
            (Step::BeforeIt | Step::AfterItsSign | Step::Inside, b'0'..=b'9') => {
                let digit = u64::from(byte.saturating_sub(b'0'));
                self.value = self.value.saturating_mul(BASE).saturating_add(digit);
                Step::Inside
            }
            (Step::Inside | Step::AfterIt, _) => {
                self.is_alone &= space;
                Step::AfterIt
            }
            (Step::BeforeIt | Step::AfterItsSign | Step::NoNumber, _) => Step::NoNumber,
        };
    }
}

#[cfg(test)]
mod tests {
    use super::Number;

    #[test]
    fn a_number_is_read_as_c_reads_it_and_alone_only_among_spaces() {
        for (text, as_the_reference, alone) in [
            ("12", Some(12), Some(12)),
            (" \n12\t", Some(12), Some(12)),
            ("+7", Some(7), Some(7)),
            ("12zz", Some(12), None),
            ("0x10", Some(0), None),
            ("1 2", Some(1), None),
            ("", None, None),
            (" ", None, None),
            ("-3", None, None),
            ("+ 3", None, None),
            ("zz", None, None),
            (
                "9223372036854775807",
                Some(9_223_372_036_854_775_807),
                Some(9_223_372_036_854_775_807),
            ),
            ("9223372036854775808", None, None),
            ("99999999999999999999999", None, None),
        ] {
            let mut number = Number::NONE_YET;
            number.read(text.as_bytes());
            assert_eq!(
                (number.as_the_reference_reads_it(), number.alone()),
                (as_the_reference, alone),
                "{text:?}"
            );
        }
    }
}
