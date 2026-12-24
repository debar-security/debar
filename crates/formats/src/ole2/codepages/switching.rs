use crate::ole2::codepages::beyond_two_bytes::{BEYOND_TWO_BYTES, FIRST_CELL_BEYOND_TWO_BYTES};
use crate::ole2::codepages::encodings::{
    JIS_X_0213_FIRST_PLANE, JIS_X_0213_SECOND_PLANE, Read, chinese_national_character,
    greek_character, halfwidth_katakana, japanese_character, japanese_supplementary_character,
    korean_character, roman_character,
};

const ESCAPE: u8 = 0x1b;
const SHIFT_OUT: u8 = 0x0e;
const SHIFT_IN: u8 = 0x0f;
const HIGH_BIT: u8 = 0x80;
const BYTES_OF_THE_LONGEST_ESCAPE: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Japanese,
    JapaneseWithOtherLanguages,
    JapaneseOfTwoPlanes,
    Korean,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CharacterSet {
    Ascii,
    Roman,
    Katakana,
    Japanese,
    JapaneseSupplement,
    JapaneseFirstPlane,
    JapaneseSecondPlane,
    Chinese,
    Korean,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SingleShiftSet {
    WesternEuropean,
    Greek,
}

enum Escape {
    NeedsAnotherByte,
    Designates(CharacterSet),
    DesignatesForASingleShift(SingleShiftSet),
    SingleShift(u8),
    HoldsNothing,
    IsNone,
}

#[derive(Debug, Clone, Copy)]
pub struct CharacterSets {
    scheme: Scheme,
    set: CharacterSet,
    single_shift: Option<SingleShiftSet>,
    held: [u8; BYTES_OF_THE_LONGEST_ESCAPE],
    held_count: usize,
    switches: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotDefined;

impl CharacterSets {
    pub const fn of(scheme: Scheme) -> Self {
        Self {
            scheme,
            set: CharacterSet::Ascii,
            single_shift: None,
            held: [0; BYTES_OF_THE_LONGEST_ESCAPE],
            held_count: 0,
            switches: 0,
        }
    }

    pub const fn switches(&self) -> u64 {
        self.switches
    }

    pub fn reads_on_as(&self, other: &Self) -> bool {
        self.scheme == other.scheme
            && self.set == other.set
            && self.single_shift == other.single_shift
            && self.held_bytes() == other.held_bytes()
    }

    pub fn gives_ascii_next(&self) -> bool {
        self.set == CharacterSet::Ascii && self.held_count == 0
    }

    pub fn is_read_as_itself(scheme: Scheme, byte: u8) -> bool {
        byte.is_ascii()
            && byte != ESCAPE
            && !(scheme == Scheme::Korean && matches!(byte, SHIFT_OUT | SHIFT_IN))
    }

    fn held_bytes(&self) -> &[u8] {
        self.held.get(..self.held_count).unwrap_or(&[])
    }

    const fn has_switched(&mut self) {
        self.switches = self.switches.saturating_add(1);
    }

    pub const fn ends_whole(&self) -> bool {
        self.held_count == 0
    }

    pub fn take(&mut self, byte: u8, emit: &mut impl FnMut(char)) -> Result<(), NotDefined> {
        if let Some(place) = self.held.get_mut(self.held_count) {
            *place = byte;
            self.held_count = self.held_count.saturating_add(1);
        }
        while self.held_count > 0 {
            let Some(taken) = self.first_taken(emit)? else {
                return Ok(());
            };
            self.held
                .rotate_left(taken.min(BYTES_OF_THE_LONGEST_ESCAPE));
            self.held_count = self.held_count.saturating_sub(taken);
        }
        Ok(())
    }

    fn first_taken(&mut self, emit: &mut impl FnMut(char)) -> Result<Option<usize>, NotDefined> {
        let held = self.held;
        let held = held.get(..self.held_count).unwrap_or(&[]);
        match held {
            [ESCAPE, ..] => self.escape_taken(held, emit),
            [SHIFT_OUT, ..] if self.scheme == Scheme::Korean => {
                self.switch_to(CharacterSet::Korean);
                Ok(Some(1))
            }
            [SHIFT_IN, ..] if self.scheme == Scheme::Korean => {
                self.switch_to(CharacterSet::Ascii);
                Ok(Some(1))
            }
            _ => match self.character(held, emit) {
                Read::Character(character) => {
                    emit(character);
                    Ok(Some(self.set.bytes_of(held)))
                }
                Read::NeedsAnotherByte => Ok(None),
                Read::NotDefined => Err(NotDefined),
            },
        }
    }

    fn switch_to(&mut self, set: CharacterSet) {
        self.set = set;
        self.has_switched();
    }

    fn escape_taken(
        &mut self,
        held: &[u8],
        emit: &mut impl FnMut(char),
    ) -> Result<Option<usize>, NotDefined> {
        match self.scheme.escape(held) {
            Escape::NeedsAnotherByte => return Ok(None),
            Escape::IsNone if self.scheme == Scheme::Korean && self.set == CharacterSet::Korean => {
                return Err(NotDefined);
            }
            Escape::IsNone => {
                emit(char::from(ESCAPE));
                return Ok(Some(1));
            }
            Escape::Designates(set) => self.switch_to(set),
            Escape::DesignatesForASingleShift(set) => {
                self.single_shift = Some(set);
                self.has_switched();
            }
            Escape::SingleShift(byte) => {
                let character = match self.single_shift {
                    Some(SingleShiftSet::WesternEuropean) => char::from(byte | HIGH_BIT),
                    Some(SingleShiftSet::Greek) if matches!(byte, 0x20..=0x7f) => {
                        greek_character(byte | HIGH_BIT).ok_or(NotDefined)?
                    }
                    Some(SingleShiftSet::Greek) | None => return Err(NotDefined),
                };
                emit(character);
            }
            Escape::HoldsNothing => self.has_switched(),
        }
        Ok(Some(held.len()))
    }

    fn character(&self, held: &[u8], emit: &mut impl FnMut(char)) -> Read {
        let Some(first) = held.first().copied() else {
            return Read::NeedsAnotherByte;
        };
        if !first.is_ascii() {
            return Read::NotDefined;
        }
        if self.set == CharacterSet::Ascii
            || (self.scheme != Scheme::Korean && matches!(first, 0x00..=0x20 | 0x7f))
        {
            return Read::Character(char::from(first));
        }
        let of_two_bytes = |cell: fn(u8, u8) -> Option<char>| match held {
            [lead @ 0x21..=0x7e, trail @ 0x21..=0x7e, ..] => {
                cell(lead | HIGH_BIT, trail | HIGH_BIT).into()
            }
            [_, _, ..] => Read::NotDefined,
            _ => Read::NeedsAnotherByte,
        };
        match self.set {
            CharacterSet::Ascii => Read::Character(char::from(first)),
            CharacterSet::Roman => Read::Character(roman_character(first)),
            CharacterSet::Katakana => halfwidth_katakana(first | HIGH_BIT).into(),
            CharacterSet::Japanese => of_two_bytes(japanese_character),
            CharacterSet::JapaneseSupplement => of_two_bytes(japanese_supplementary_character),
            CharacterSet::Chinese => of_two_bytes(chinese_national_character),
            CharacterSet::Korean => of_two_bytes(korean_character),
            CharacterSet::JapaneseFirstPlane | CharacterSet::JapaneseSecondPlane => {
                let [lead, trail, ..] = held else {
                    return Read::NeedsAnotherByte;
                };
                let plane = if self.set == CharacterSet::JapaneseFirstPlane {
                    &JIS_X_0213_FIRST_PLANE
                } else {
                    &JIS_X_0213_SECOND_PLANE
                };
                match plane.unit_at(*lead, *trail) {
                    Some(unit) => character_of_a_plane(unit, emit),
                    None => Read::NotDefined,
                }
            }
        }
    }
}

fn character_of_a_plane(unit: u16, emit: &mut impl FnMut(char)) -> Read {
    let beyond = unit
        .checked_sub(FIRST_CELL_BEYOND_TWO_BYTES)
        .and_then(|index| BEYOND_TWO_BYTES.get(usize::from(index)));
    match beyond {
        None => char::from_u32(u32::from(unit)).into(),
        Some((character, None)) => Read::Character(*character),
        Some((character, Some(combining))) => {
            emit(*character);
            Read::Character(*combining)
        }
    }
}

impl CharacterSet {
    fn bytes_of(self, held: &[u8]) -> usize {
        let is_alone = held
            .first()
            .is_some_and(|first| matches!(first, 0x00..=0x20 | 0x7f));
        match self {
            Self::Ascii | Self::Roman | Self::Katakana => 1,
            _ if is_alone => 1,
            Self::Japanese
            | Self::JapaneseSupplement
            | Self::JapaneseFirstPlane
            | Self::JapaneseSecondPlane
            | Self::Chinese
            | Self::Korean => 2,
        }
    }
}

impl Scheme {
    fn escape(self, held: &[u8]) -> Escape {
        use CharacterSet as Set;
        if self == Self::Korean {
            return match held {
                [_] | [_, b'$'] | [_, b'$', b')'] => Escape::NeedsAnotherByte,
                [_, b'$', b')', b'C'] => Escape::HoldsNothing,
                _ => Escape::IsNone,
            };
        }
        let has_other_languages = self == Self::JapaneseWithOtherLanguages;
        let has_two_planes = self == Self::JapaneseOfTwoPlanes;
        let goes_beyond = has_other_languages || has_two_planes;
        match held {
            [_] | [_, _] => Escape::NeedsAnotherByte,
            [_, b'(', b'B'] => Escape::Designates(Set::Ascii),
            [_, b'(', b'J'] => Escape::Designates(Set::Roman),
            [_, b'$', b'@' | b'B'] => Escape::Designates(Set::Japanese),
            [_, b'(', b'I'] if goes_beyond => Escape::Designates(Set::Katakana),
            [_, b'$', b'('] if goes_beyond => Escape::NeedsAnotherByte,
            [_, b'$', b'A'] if has_other_languages => Escape::Designates(Set::Chinese),
            [_, b'$', b'(', b'C'] if has_other_languages => Escape::Designates(Set::Korean),
            [_, b'$', b'(', b'D'] if has_other_languages => {
                Escape::Designates(Set::JapaneseSupplement)
            }
            [_, b'$', b'(', b'O' | b'Q'] if has_two_planes => {
                Escape::Designates(Set::JapaneseFirstPlane)
            }
            [_, b'$', b'(', b'P'] if has_two_planes => Escape::Designates(Set::JapaneseSecondPlane),
            [_, b'.', b'A'] if has_other_languages => {
                Escape::DesignatesForASingleShift(SingleShiftSet::WesternEuropean)
            }
            [_, b'.', b'F'] if has_other_languages => {
                Escape::DesignatesForASingleShift(SingleShiftSet::Greek)
            }
            [_, b'N', byte] if has_other_languages => Escape::SingleShift(*byte),
            _ => Escape::IsNone,
        }
    }
}
