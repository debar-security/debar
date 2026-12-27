use crate::xml::transcoded::Written;

const ESCAPE: u8 = 0x1b;
const SHIFT_OUT: u8 = 0x0e;
const SHIFT_IN: u8 = 0x0f;
const BYTES_AFTER_AN_ESCAPE: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchingFamily {
    Japanese,
    Japanese1,
    Japanese2,
    Japanese3,
    Korean,
    Chinese,
    ChineseExtended,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Set {
    Ascii,
    Roman,
    Katakana,
    TwoBytes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Switch {
    To(Set),
    NamesASetNotYetInUse,
    OneCharacterOfOneByte,
    OneCharacterOfTwoBytes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sequence {
    IsWhole(Switch),
    GoesOn,
    IsNone,
}

impl SwitchingFamily {
    const fn sequence(self, after_an_escape: &[u8]) -> Sequence {
        let is_japanese = !self.shifts();
        let knows_jis_x_0212 = matches!(self, Self::Japanese1 | Self::Japanese2);
        let is_of_two_lands = matches!(self, Self::Japanese2);
        let knows_jis_x_0213 = matches!(self, Self::Japanese3);
        let is_chinese = matches!(self, Self::Chinese | Self::ChineseExtended);
        let is_extended = matches!(self, Self::ChineseExtended);
        match after_an_escape {
            b"$" => Sequence::GoesOn,
            b"(" if is_japanese => Sequence::GoesOn,
            b"$(" if knows_jis_x_0212 || knows_jis_x_0213 => Sequence::GoesOn,
            b"." if is_of_two_lands => Sequence::GoesOn,
            b"$)" if !is_japanese => Sequence::GoesOn,
            b"$*" if is_chinese => Sequence::GoesOn,
            b"$+" if is_extended => Sequence::GoesOn,
            b"(B" if is_japanese => Sequence::IsWhole(Switch::To(Set::Ascii)),
            b"(J" if is_japanese => Sequence::IsWhole(Switch::To(Set::Roman)),
            b"(I" if is_of_two_lands || knows_jis_x_0213 => {
                Sequence::IsWhole(Switch::To(Set::Katakana))
            }
            b"$@" | b"$B" if is_japanese => Sequence::IsWhole(Switch::To(Set::TwoBytes)),
            b"$(D" if knows_jis_x_0212 => Sequence::IsWhole(Switch::To(Set::TwoBytes)),
            b"$A" | b"$(C" if is_of_two_lands => Sequence::IsWhole(Switch::To(Set::TwoBytes)),
            b"$(O" | b"$(P" | b"$(Q" if knows_jis_x_0213 => {
                Sequence::IsWhole(Switch::To(Set::TwoBytes))
            }
            b".A" | b".F" if is_of_two_lands => Sequence::IsWhole(Switch::NamesASetNotYetInUse),
            b"$)C" if matches!(self, Self::Korean) => {
                Sequence::IsWhole(Switch::NamesASetNotYetInUse)
            }
            b"$)A" | b"$)G" | b"$*H" if is_chinese => {
                Sequence::IsWhole(Switch::NamesASetNotYetInUse)
            }
            b"$)E" | b"$+I" | b"$+J" | b"$+K" | b"$+L" | b"$+M" if is_extended => {
                Sequence::IsWhole(Switch::NamesASetNotYetInUse)
            }
            b"N" if is_of_two_lands => Sequence::IsWhole(Switch::OneCharacterOfOneByte),
            b"N" if is_chinese => Sequence::IsWhole(Switch::OneCharacterOfTwoBytes),
            b"O" if is_extended => Sequence::IsWhole(Switch::OneCharacterOfTwoBytes),
            _ => Sequence::IsNone,
        }
    }

    const fn returns_to_ascii_at_the_end_of_a_line(self) -> bool {
        matches!(self, Self::Chinese | Self::ChineseExtended)
    }

    const fn shifts(self) -> bool {
        matches!(self, Self::Korean | Self::Chinese | Self::ChineseExtended)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    BetweenCharacters,
    InAnEscape {
        after_it: [u8; BYTES_AFTER_AN_ESCAPE],
        length: usize,
    },
    TheOneByte,
    TheFirstOfTwo,
    TheSecondOfTwo,
}

pub struct Switches {
    family: SwitchingFamily,
    step: Step,
    set: Set,
}

impl Switches {
    pub const fn of(family: SwitchingFamily) -> Self {
        Self {
            family,
            step: Step::BetweenCharacters,
            set: Set::Ascii,
        }
    }

    pub fn is_between_characters(&self) -> bool {
        self.step == Step::BetweenCharacters
    }

    pub fn read(&mut self, byte: u8, written: &mut Written) {
        self.step = match self.step {
            Step::BetweenCharacters => self.begun_by(byte, written),
            Step::InAnEscape { after_it, length } => {
                self.in_an_escape(after_it, length, byte, written)
            }
            Step::TheOneByte if matches!(byte, 0x20..=0x7f) => {
                written.a_character_not_known();
                Step::BetweenCharacters
            }
            Step::TheFirstOfTwo if is_half_a_character(byte) => Step::TheSecondOfTwo,
            Step::TheSecondOfTwo if is_half_a_character(byte) => {
                written.a_character_not_known();
                Step::BetweenCharacters
            }
            Step::TheOneByte | Step::TheFirstOfTwo | Step::TheSecondOfTwo => {
                written.malformed();
                self.begun_by(byte, written)
            }
        };
    }

    fn begun_by(&mut self, byte: u8, written: &mut Written) -> Step {
        match (byte, self.set) {
            (ESCAPE, _) => {
                return Step::InAnEscape {
                    after_it: [0; BYTES_AFTER_AN_ESCAPE],
                    length: 0,
                };
            }
            (SHIFT_OUT, _) if self.family.shifts() => self.set = Set::TwoBytes,
            (SHIFT_IN, _) if self.family.shifts() => self.set = Set::Ascii,
            (0x80.., _) => written.malformed(),
            (..=0x20 | 0x7f, set) => {
                written.ascii(byte);
                if set == Set::TwoBytes && self.family.shifts() {
                    written.name_what_follows_as_malformed();
                }
                if byte == b'\n' && self.family.returns_to_ascii_at_the_end_of_a_line() {
                    self.set = Set::Ascii;
                }
            }
            (_, Set::TwoBytes) if is_half_a_character(byte) => return Step::TheSecondOfTwo,
            (b'\\' | b'~', Set::Roman) | (0x21..=0x5f, Set::Katakana) => {
                written.a_character_not_known();
            }
            (_, Set::Ascii | Set::Roman) => written.ascii(byte),
            (_, Set::Katakana | Set::TwoBytes) => written.malformed(),
        }
        Step::BetweenCharacters
    }

    fn in_an_escape(
        &mut self,
        mut after_it: [u8; BYTES_AFTER_AN_ESCAPE],
        length: usize,
        byte: u8,
        written: &mut Written,
    ) -> Step {
        if let Some(next) = after_it.get_mut(length) {
            *next = byte;
        }
        let length = length.saturating_add(1);
        let read = after_it.get(..length).unwrap_or_default();
        match self.family.sequence(read) {
            Sequence::IsWhole(switch) => return self.switched(switch),
            Sequence::GoesOn => return Step::InAnEscape { after_it, length },
            Sequence::IsNone => {}
        }
        written.ascii(ESCAPE);
        written.name_what_follows_as_malformed();
        let mut step = Step::BetweenCharacters;
        for byte in read {
            self.step = step;
            self.read(*byte, written);
            step = self.step;
        }
        step
    }

    const fn switched(&mut self, switch: Switch) -> Step {
        match switch {
            Switch::To(set) => self.set = set,
            Switch::NamesASetNotYetInUse => {}
            Switch::OneCharacterOfOneByte => return Step::TheOneByte,
            Switch::OneCharacterOfTwoBytes => return Step::TheFirstOfTwo,
        }
        Step::BetweenCharacters
    }
}

const fn is_half_a_character(byte: u8) -> bool {
    matches!(byte, 0x21..=0x7e)
}
