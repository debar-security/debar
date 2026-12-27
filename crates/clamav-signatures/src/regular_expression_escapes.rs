use crate::regular_expression_classes::{ByteClass, horizontal_space, vertical_space};
use crate::regular_expression_items::{Item, Reference, ReferenceTarget};
use crate::regular_expression_numbers::{
    LARGEST_GROUP_NUMBER, blanks_at_the_start, counted_repetition, number_at_the_start,
};
use crate::regular_expression_options::Options;
use crate::regular_expression_reader::{Atom, Reader};
use crate::regular_expression_syntax::{MalformedRegularExpression, UnsupportedConstruct};
use crate::regular_expression_zero_width::{subject_end, subject_start};
use crate::unicode_properties::property_named;

const FURTHER_OCTAL_DIGITS: usize = 2;
const HEXADECIMAL_DIGITS: usize = 2;
const PRINTABLE: std::ops::RangeInclusive<u8> = 0x20..=0x7e;
const CONTROL_BIT: u8 = 0x40;

pub(crate) enum DataEscape {
    Byte(u8),
    Bytes(ByteClass),
}

impl<'p> Reader<'p> {
    pub(crate) fn escape(
        &mut self,
        options: Options,
    ) -> Result<Atom<'p>, MalformedRegularExpression> {
        let zero_width = self.zero_width(options);
        let fixed = |tree| Ok(Atom::Fixed(Item::ZeroWidth(tree)));
        let letter = self
            .peek()
            .ok_or(MalformedRegularExpression::MalformedEscape)?;
        let item = match letter {
            b'1'..=b'9' => return self.digits_escape(options),
            b'b' | b'B' => {
                self.advance(1);
                return fixed(zero_width.word_boundary(letter == b'b'));
            }
            b'A' => {
                self.advance(1);
                return fixed(subject_start());
            }
            b'z' => {
                self.advance(1);
                return fixed(subject_end());
            }
            b'Z' => {
                self.advance(1);
                return fixed(zero_width.subject_end_or_before_final_newline());
            }
            b'G' => {
                self.advance(1);
                self.note(UnsupportedConstruct::ContinuationAnchor);
                return Ok(Atom::Fixed(Item::Unsupported));
            }
            b'K' if self.lookarounds_open > 0 => {
                return Err(MalformedRegularExpression::MatchStartResetInALookaround);
            }
            b'K' => {
                self.advance(1);
                self.note(UnsupportedConstruct::MatchStartReset);
                return Ok(Atom::Fixed(Item::Unsupported));
            }
            b'g' | b'k' => {
                self.advance(1);
                return self.reference_escape(letter, options);
            }
            b'R' => Item::LineBreak(self.settings.line_breaks),
            b'X' => Item::CharacterCluster,
            b'C' => Item::Byte(ByteClass::default().complement()),
            b'N' => {
                let after = self.rest().get(1..).unwrap_or_default();
                if after.first() == Some(&b'{') && counted_repetition(after)?.is_none() {
                    return Err(MalformedRegularExpression::UnknownEscape(letter));
                }
                Item::Byte(ByteClass::of([self.settings.newline]).complement())
            }
            _ => {
                return Ok(Atom::Repeatable(Item::Byte(
                    match self.data_escape(options)? {
                        DataEscape::Byte(byte) => self.settings.folded(byte, options),
                        DataEscape::Bytes(bytes) => bytes,
                    },
                )));
            }
        };
        self.advance(1);
        Ok(Atom::Repeatable(item))
    }

    pub(crate) fn data_escape(
        &mut self,
        options: Options,
    ) -> Result<DataEscape, MalformedRegularExpression> {
        let letter = self
            .next()
            .ok_or(MalformedRegularExpression::MalformedEscape)?;
        let one_of = |bytes: ByteClass, negated: bool| {
            Ok(DataEscape::Bytes(if negated {
                bytes.complement()
            } else {
                bytes
            }))
        };
        let byte = match letter {
            b'd' | b'D' => {
                return one_of(ByteClass::of(b'0'..=b'9'), letter == b'D');
            }
            b'w' | b'W' => return one_of(self.settings.words(options), letter == b'W'),
            b's' | b'S' => return one_of(self.settings.spaces(options), letter == b'S'),
            b'h' | b'H' => return one_of(horizontal_space(), letter == b'H'),
            b'v' | b'V' => return one_of(vertical_space(), letter == b'V'),
            b'p' | b'P' => return one_of(self.property(options)?, letter == b'P'),
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'f' => 0x0c,
            b'e' => 0x1b,
            b'a' => 0x07,
            b'x' => self.hexadecimal()?,
            b'o' => {
                if self.next() != Some(b'{') {
                    return Err(MalformedRegularExpression::MalformedEscape);
                }
                self.braced_number(8)?
            }
            b'0'..=b'7' => {
                self.step_back();
                self.octal()?
            }
            b'c' => {
                let control = self
                    .next()
                    .filter(|control| PRINTABLE.contains(control))
                    .ok_or(MalformedRegularExpression::MalformedEscape)?;
                control.to_ascii_uppercase() ^ CONTROL_BIT
            }
            other if other.is_ascii_alphanumeric() => {
                return Err(MalformedRegularExpression::UnknownEscape(other));
            }
            other => other,
        };
        Ok(DataEscape::Byte(byte))
    }

    fn property(&mut self, options: Options) -> Result<ByteClass, MalformedRegularExpression> {
        let first = self
            .next()
            .ok_or(MalformedRegularExpression::MalformedEscape)?;
        let name = if first == b'{' {
            let length = self
                .rest()
                .iter()
                .position(|byte| *byte == b'}')
                .ok_or(MalformedRegularExpression::MalformedEscape)?;
            let name = self.rest().get(..length).unwrap_or_default();
            self.advance(length.saturating_add(1));
            name.to_vec()
        } else if first.is_ascii_alphabetic() {
            vec![first]
        } else {
            return Err(MalformedRegularExpression::MalformedEscape);
        };
        property_named(&name, options.caseless).ok_or(MalformedRegularExpression::UnknownProperty)
    }

    fn hexadecimal(&mut self) -> Result<u8, MalformedRegularExpression> {
        if self.take(b"{") {
            return self.braced_number(16);
        }
        let digits = self
            .rest()
            .iter()
            .take(HEXADECIMAL_DIGITS)
            .take_while(|byte| byte.is_ascii_hexdigit())
            .count();
        self.number_of_digits(digits, 16)
    }

    fn octal(&mut self) -> Result<u8, MalformedRegularExpression> {
        let digits = self
            .rest()
            .iter()
            .take(FURTHER_OCTAL_DIGITS.saturating_add(1))
            .take_while(|byte| (b'0'..=b'7').contains(*byte))
            .count();
        self.number_of_digits(digits, 8)
    }

    fn braced_number(&mut self, radix: u32) -> Result<u8, MalformedRegularExpression> {
        self.skip_blanks();
        let digits = self
            .rest()
            .iter()
            .take_while(|byte| char::from(**byte).is_digit(radix))
            .count();
        let value = self.number_of_digits(digits, radix)?;
        self.skip_blanks();
        if self.next() != Some(b'}') {
            return Err(MalformedRegularExpression::MalformedEscape);
        }
        Ok(value)
    }

    fn number_of_digits(
        &mut self,
        digits: usize,
        radix: u32,
    ) -> Result<u8, MalformedRegularExpression> {
        let text = self.rest().get(..digits).unwrap_or_default();
        if text.is_empty() {
            return Err(MalformedRegularExpression::MalformedEscape);
        }
        self.advance(digits);
        text.iter()
            .try_fold(0u32, |value, digit| {
                value
                    .checked_mul(radix)?
                    .checked_add(char::from(*digit).to_digit(radix)?)
            })
            .and_then(|value| u8::try_from(value).ok())
            .ok_or(MalformedRegularExpression::CharacterTooLarge)
    }

    fn digits_escape(&mut self, options: Options) -> Result<Atom<'p>, MalformedRegularExpression> {
        let (number, length) = number_at_the_start(self.rest(), LARGEST_GROUP_NUMBER);
        let must_be_a_reference = matches!(self.peek(), Some(b'8' | b'9'))
            || number.is_some_and(|number| number < 10 || number <= self.groups);
        if must_be_a_reference {
            self.advance(length);
            let number = number.ok_or(MalformedRegularExpression::ReferenceToNoGroup)?;
            return Ok(self.reference(ReferenceTarget::Number(number), options));
        }
        let byte = self.octal()?;
        Ok(Atom::Repeatable(Item::Byte(
            self.settings.folded(byte, options),
        )))
    }

    pub(crate) fn reference(&mut self, target: ReferenceTarget<'p>, options: Options) -> Atom<'p> {
        self.refer_to(target);
        let within_its_group = match target {
            ReferenceTarget::Number(group) => self.open_groups.contains(&group),
            ReferenceTarget::Name(name) => self
                .open_groups
                .iter()
                .any(|group| self.names.name_of(*group) == Some(name)),
        };
        Atom::Repeatable(Item::Reference(Reference {
            target,
            folding: self.settings.folding(options),
            within_its_group,
        }))
    }

    fn reference_escape(
        &mut self,
        letter: u8,
        options: Options,
    ) -> Result<Atom<'p>, MalformedRegularExpression> {
        let is_g = letter == b'g';
        match self.peek() {
            Some(b'<' | b'\'') => {
                let terminator = if self.next() == Some(b'<') {
                    b'>'
                } else {
                    b'\''
                };
                if !is_g {
                    let name = self.name_ending_with(terminator)?;
                    return Ok(self.reference(ReferenceTarget::Name(name), options));
                }
                let target = match self.signed_number(LARGEST_GROUP_NUMBER)? {
                    Some(_) if self.peek() != Some(terminator) => {
                        return Err(MalformedRegularExpression::MalformedEscape);
                    }
                    Some(number) => {
                        self.advance(1);
                        ReferenceTarget::Number(number)
                    }
                    None => ReferenceTarget::Name(self.name_ending_with(terminator)?),
                };
                self.refer_to(target);
                self.note(UnsupportedConstruct::Recursion);
                Ok(Atom::Repeatable(Item::Unsupported))
            }
            Some(b'{') => {
                self.advance(1);
                if is_g {
                    let blanks = blanks_at_the_start(self.rest());
                    let before = self.at;
                    self.advance(blanks);
                    if let Some(number) = self.signed_number(LARGEST_GROUP_NUMBER)? {
                        self.skip_blanks();
                        if number == 0 || self.next() != Some(b'}') {
                            return Err(MalformedRegularExpression::ReferenceToNoGroup);
                        }
                        return Ok(self.reference(ReferenceTarget::Number(number), options));
                    }
                    self.at = before;
                }
                let name = self.name_ending_with(b'}')?;
                Ok(self.reference(ReferenceTarget::Name(name), options))
            }
            _ if is_g => match self.signed_number(LARGEST_GROUP_NUMBER)? {
                Some(0) => Err(MalformedRegularExpression::ReferenceToNoGroup),
                Some(number) => Ok(self.reference(ReferenceTarget::Number(number), options)),
                None => Err(MalformedRegularExpression::MalformedEscape),
            },
            _ => Err(MalformedRegularExpression::MalformedEscape),
        }
    }
}
