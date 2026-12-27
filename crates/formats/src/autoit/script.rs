use std::rc::Rc;

use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

use crate::autoit::words::{FUNCTIONS, KEYWORDS};
use crate::byte_store::Production;
use crate::charged_instructions::charge_instructions;
use crate::module::ModuleError;
use crate::object::Object;

pub const LEAST_SCRIPT_BYTES: u64 = 4;
const BYTES_THAT_TELL_THE_CHARACTERS: usize = 20;
const LITTLE_ENDIAN_MARK: [u8; 2] = [0xFF, 0xFE];
const PIECE_BYTES: usize = 4096;
const STRING_BYTES_TAKEN_TOGETHER: u64 = 4096;
const WRITTEN_TOGETHER: usize = 4096;
const INSTRUCTIONS_FOR_A_TOKEN: u64 = 350;
const INSTRUCTIONS_FOR_A_DOUBLE: u64 = 3_500;
const INSTRUCTIONS_FOR_A_CHARACTER: u64 = 25;
const SIGNIFICANT_DIGITS: usize = 6;

const KEYWORD: u8 = 0x00;
const FUNCTION: u8 = 0x01;
const INTEGER: u8 = 0x05;
const LONG_INTEGER: u8 = 0x10;
const DOUBLE: u8 = 0x20;
const FIRST_STRING: u8 = 0x30;
const MACRO: u8 = 0x32;
const VARIABLE: u8 = 0x33;
const USER_FUNCTION: u8 = 0x34;
const PROPERTY: u8 = 0x35;
const STRING: u8 = 0x36;
const LAST_STRING: u8 = 0x37;
const FIRST_OPERATOR: u8 = 0x40;
const END_OF_LINE: u8 = 0x7F;
const OPERATORS: [&str; 25] = [
    ",", "=", ">", "<", "<>", ">=", "<=", "(", ")", "+", "-", "/", "*", "&", "[", "]", "==", "^",
    "+=", "-=", "/=", "*=", "&=", "?", ":",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Strings {
    ByteForACharacter,
    Whole,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Characters {
    AllKept,
    SomeLost,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptEnd {
    WhereItsLinesEnd,
    BeforeIt,
    PastTheRoom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rendered {
    pub ended: ScriptEnd,
    pub characters: Characters,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Narrowing {
    AfterAMark,
    BytesAsTheyAre,
    LowBytes,
}

impl Narrowing {
    pub fn of(start: &[u8], length: u64) -> Self {
        if length > 4
            && let [first, second, third, ..] = start
            && [*first, *second] == LITTLE_ENDIAN_MARK
            && *third != 0
        {
            return Self::AfterAMark;
        }
        let told_by = start.get(..BYTES_THAT_TELL_THE_CHARACTERS).unwrap_or(start);
        let latin = told_by
            .as_chunks::<2>()
            .0
            .iter()
            .filter(|[low, high]| *low != 0 && *high == 0)
            .count();
        if latin.saturating_mul(4) < told_by.len() {
            Self::BytesAsTheyAre
        } else {
            Self::LowBytes
        }
    }

    pub fn narrowed(self, bytes: &[u8]) -> Vec<u8> {
        let mut made = Vec::new();
        let mut narrower = Narrower::new(self, bytes.length());
        narrower.take(bytes, &mut made);
        narrower.end(&mut made);
        made
    }
}

struct Narrower {
    narrowing: Narrowing,
    characters: u64,
    taken: u64,
    last_after_a_mark: Option<u8>,
    lost: Characters,
}

impl Narrower {
    const fn new(narrowing: Narrowing, length: u64) -> Self {
        Self {
            narrowing,
            characters: length >> 1,
            taken: 0,
            last_after_a_mark: None,
            lost: Characters::AllKept,
        }
    }

    fn take(&mut self, bytes: &[u8], into: &mut Vec<u8>) {
        for byte in bytes {
            let at = self.taken;
            self.taken = at.saturating_add(1);
            let high = at & 1 == 1;
            if self.narrowing == Narrowing::AfterAMark {
                if at.saturating_add(1) == self.characters {
                    self.last_after_a_mark = Some(*byte);
                }
                if at < LITTLE_ENDIAN_MARK.length() {
                    continue;
                }
            }
            if *byte != 0 && (high || self.narrowing == Narrowing::BytesAsTheyAre) {
                self.lost = Characters::SomeLost;
            }
            let kept = match self.narrowing {
                Narrowing::AfterAMark | Narrowing::LowBytes => !high,
                Narrowing::BytesAsTheyAre => at < self.characters,
            };
            if kept {
                into.push(*byte);
            }
        }
    }

    fn end(&mut self, into: &mut Vec<u8>) {
        into.extend(self.last_after_a_mark.take());
    }
}

#[derive(Default)]
struct WholeCharacters {
    low: Option<u8>,
    high_surrogate: Option<u16>,
}

impl WholeCharacters {
    fn take(&mut self, bytes: &[u8], into: &mut Vec<u8>) {
        for byte in bytes {
            let Some(low) = self.low.take() else {
                self.low = Some(*byte);
                continue;
            };
            let unit = u16::from_le_bytes([low, *byte]);
            if let Some(high) = self.high_surrogate.take() {
                if let 0xDC00..=0xDFFF = unit {
                    let pair = (u32::from(high & 0x3FF) << 10) | u32::from(unit & 0x3FF);
                    encoded(pair.saturating_add(0x1_0000), into);
                    continue;
                }
                encoded(u32::from(high), into);
            }
            if let 0xD800..=0xDBFF = unit {
                self.high_surrogate = Some(unit);
            } else {
                encoded(u32::from(unit), into);
            }
        }
    }

    fn end(&mut self, into: &mut Vec<u8>) {
        if let Some(high) = self.high_surrogate.take() {
            encoded(u32::from(high), into);
        }
    }
}

fn encoded(character: u32, into: &mut Vec<u8>) {
    if let Some(character) = char::from_u32(character) {
        into.extend_from_slice(character.encode_utf8(&mut [0; 4]).as_bytes());
        return;
    }
    let [low, high, ..] = character.to_le_bytes();
    into.extend_from_slice(&[
        0xE0 | (high >> 4),
        0x80 | ((high & 0x0F) << 2) | (low >> 6),
        0x80 | (low & 0x3F),
    ]);
}

struct Tokens<'o> {
    bytes: Object<'o>,
    at: u64,
    piece: Vec<u8>,
    piece_at: u64,
}

impl Tokens<'_> {
    fn left(&self) -> u64 {
        self.bytes.length().saturating_sub(self.at)
    }

    fn next_bytes(&mut self, wanted: usize) -> Result<&[u8], InputError> {
        let wanted = usize::try_from(self.left())
            .unwrap_or(usize::MAX)
            .min(wanted)
            .min(PIECE_BYTES);
        let start = usize::try_from(self.at.saturating_sub(self.piece_at)).unwrap_or(usize::MAX);
        let end = start.saturating_add(wanted);
        if self.at >= self.piece_at && end <= self.piece.len() {
            return Ok(self.piece.get(start..end).unwrap_or_default());
        }
        let length = usize::try_from(self.left())
            .unwrap_or(usize::MAX)
            .min(PIECE_BYTES);
        self.piece.resize(length, 0);
        self.bytes.read_at(self.at, &mut self.piece)?;
        self.piece_at = self.at;
        Ok(self.piece.get(..wanted).unwrap_or_default())
    }

    fn step_over(&mut self, bytes: usize) {
        self.at = self
            .at
            .saturating_add(u64::try_from(bytes).unwrap_or(u64::MAX));
    }

    fn byte(&mut self) -> Result<Option<u8>, InputError> {
        let byte = self.next_bytes(1)?.first().copied();
        self.step_over(1);
        Ok(byte)
    }

    fn field<const LENGTH: usize>(&mut self) -> Result<Option<[u8; LENGTH]>, InputError> {
        let mut field = [0; LENGTH];
        if self.left() < field.length() {
            return Ok(None);
        }
        field.copy_from_slice(self.next_bytes(LENGTH)?);
        self.step_over(LENGTH);
        Ok(Some(field))
    }

    fn operand<const LENGTH: usize>(&mut self) -> Result<Option<[u8; LENGTH]>, InputError> {
        if self.left() <= [0u8; LENGTH].length() {
            return Ok(None);
        }
        self.field()
    }

    fn numbered_word<const WORDS: usize>(
        &mut self,
        words: &[&'static str; WORDS],
    ) -> Result<Option<&'static str>, InputError> {
        Ok(self
            .operand()?
            .and_then(|number| usize::try_from(u32::from_le_bytes(number)).ok())
            .and_then(|number| words.get(number).copied()))
    }
}

struct Text<'p> {
    production: &'p mut dyn Production,
    waiting: Vec<u8>,
    room: u64,
}

impl Text<'_> {
    fn word(&mut self, word: &str) {
        self.waiting.extend_from_slice(word.as_bytes());
        self.waiting.push(b' ');
    }

    fn written_when(&mut self, least: usize) -> Result<bool, ModuleError> {
        if self.waiting.len() >= least {
            self.production.write(&self.waiting)?;
            self.waiting.clear();
        }
        Ok(self.production.length() <= self.room)
    }
}

pub fn rendered(
    script: &Rc<dyn ObjectBytes>,
    work: &WorkMeter,
    strings: Strings,
    room: u64,
    production: &mut dyn Production,
) -> Result<Rendered, ModuleError> {
    let mut tokens = Tokens {
        bytes: Object::kept(Rc::clone(script), work.clone()),
        at: 0,
        piece: Vec::new(),
        piece_at: 0,
    };
    let mut text = Text {
        production,
        waiting: Vec::new(),
        room,
    };
    let mut characters = Characters::AllKept;
    let mut lines = tokens.field()?.map_or(0, u32::from_le_bytes);
    let mut ended = ScriptEnd::WhereItsLinesEnd;
    while lines > 0 && ended == ScriptEnd::WhereItsLinesEnd {
        charge_instructions(work, INSTRUCTIONS_FOR_A_TOKEN)?;
        let token = tokens.byte()?;
        if token == Some(END_OF_LINE) {
            lines = lines.saturating_sub(1);
            text.waiting.push(b'\n');
        } else {
            let read = match token {
                Some(token) => rendered_token(token, &mut tokens, work, strings, &mut text)?,
                None => None,
            };
            match read {
                Some(Characters::AllKept) => {}
                Some(Characters::SomeLost) => characters = Characters::SomeLost,
                None => ended = ScriptEnd::BeforeIt,
            }
        }
        if !text.written_when(WRITTEN_TOGETHER)? {
            ended = ScriptEnd::PastTheRoom;
        }
    }
    if ended == ScriptEnd::WhereItsLinesEnd && tokens.left() > 0 {
        ended = ScriptEnd::BeforeIt;
    }
    if !text.written_when(0)? {
        ended = ScriptEnd::PastTheRoom;
    }
    Ok(Rendered { ended, characters })
}

fn rendered_token(
    token: u8,
    tokens: &mut Tokens<'_>,
    work: &WorkMeter,
    strings: Strings,
    text: &mut Text<'_>,
) -> Result<Option<Characters>, ModuleError> {
    let named = match token {
        KEYWORD => tokens.numbered_word(&KEYWORDS)?,
        FUNCTION => tokens.numbered_word(&FUNCTIONS)?,
        FIRST_STRING..=LAST_STRING => return string(token, tokens, work, strings, text),
        INTEGER | LONG_INTEGER | DOUBLE => {
            let Some(number) = number(token, tokens, work)? else {
                return Ok(None);
            };
            text.word(&number);
            return Ok(Some(Characters::AllKept));
        }
        _ => token
            .checked_sub(FIRST_OPERATOR)
            .and_then(|operator| OPERATORS.get(usize::from(operator)).copied()),
    };
    Ok(named.map(|name| {
        text.word(name);
        Characters::AllKept
    }))
}

fn number(
    token: u8,
    tokens: &mut Tokens<'_>,
    work: &WorkMeter,
) -> Result<Option<String>, InputError> {
    Ok(match token {
        INTEGER => tokens
            .operand()?
            .map(|integer| format!("0x{:08x}", u32::from_le_bytes(integer))),
        LONG_INTEGER => tokens.operand::<8>()?.map(|integer| {
            let integer = u64::from_le_bytes(integer);
            let carried_into_the_high_half = if integer & 0x8000_0000 == 0 {
                0
            } else {
                0xFFFF_FFFF_0000_0000
            };
            format!(
                "0x{:016x}",
                integer.wrapping_add(carried_into_the_high_half)
            )
        }),
        _ => {
            charge_instructions(work, INSTRUCTIONS_FOR_A_DOUBLE)?;
            tokens
                .operand()?
                .map(|double| shortest_of_six_digits(f64::from_le_bytes(double)))
        }
    })
}

fn string(
    token: u8,
    tokens: &mut Tokens<'_>,
    work: &WorkMeter,
    strings: Strings,
    text: &mut Text<'_>,
) -> Result<Option<Characters>, ModuleError> {
    let Some(characters) = tokens.operand()?.map(u32::from_le_bytes) else {
        return Ok(None);
    };
    let bytes = u64::from(characters).saturating_mul(2);
    if tokens.left() <= bytes {
        return Ok(None);
    }
    text.waiting.extend(match token {
        MACRO => Some(b'@'),
        VARIABLE => Some(b'$'),
        PROPERTY => Some(b'.'),
        STRING => Some(b'"'),
        _ => None,
    });
    let [low, high, ..] = characters.to_le_bytes();
    let key = [low, high];
    let mut start = [0; BYTES_THAT_TELL_THE_CHARACTERS];
    let told_by = usize::try_from(bytes)
        .unwrap_or(usize::MAX)
        .min(start.len());
    let start = start.get_mut(..told_by).unwrap_or_default();
    start.copy_from_slice(tokens.next_bytes(told_by)?);
    unmasked(start, key);
    let mut narrower = Narrower::new(Narrowing::of(start, bytes), bytes);
    let mut whole = WholeCharacters::default();
    let mut left = bytes;
    while left > 0 {
        let piece_bytes = left.min(STRING_BYTES_TAKEN_TOGETHER);
        charge_instructions(
            work,
            (piece_bytes >> 1).saturating_mul(INSTRUCTIONS_FOR_A_CHARACTER),
        )?;
        let mut piece = tokens
            .next_bytes(usize::try_from(piece_bytes).unwrap_or(0))?
            .to_vec();
        tokens.step_over(piece.len());
        unmasked(&mut piece, key);
        match strings {
            Strings::ByteForACharacter => narrower.take(&piece, &mut text.waiting),
            Strings::Whole => whole.take(&piece, &mut text.waiting),
        }
        left = left.saturating_sub(piece_bytes);
        if !text.written_when(WRITTEN_TOGETHER)? {
            break;
        }
    }
    match strings {
        Strings::ByteForACharacter => narrower.end(&mut text.waiting),
        Strings::Whole => whole.end(&mut text.waiting),
    }
    if token == STRING {
        text.waiting.push(b'"');
    }
    if token != USER_FUNCTION {
        text.waiting.push(b' ');
    }
    Ok(Some(narrower.lost))
}

fn unmasked(bytes: &mut [u8], key: [u8; 2]) {
    let [low, high] = key;
    for pair in bytes.as_chunks_mut::<2>().0 {
        let [first, second] = pair;
        *first ^= low;
        *second ^= high;
    }
}

fn shortest_of_six_digits(number: f64) -> String {
    if number.is_nan() {
        return if number.is_sign_negative() {
            "-nan"
        } else {
            "nan"
        }
        .to_owned();
    }
    if number.is_infinite() {
        return if number < 0.0 { "-inf" } else { "inf" }.to_owned();
    }
    let last_digit = SIGNIFICANT_DIGITS.saturating_sub(1);
    let scientific = format!("{number:.last_digit$e}");
    let (digits, exponent) = scientific.split_once('e').unwrap_or((&scientific, "0"));
    let exponent: i32 = exponent.parse().unwrap_or(0);
    if (-4..0).contains(&exponent) {
        let decimals =
            last_digit.saturating_add(usize::try_from(exponent.unsigned_abs()).unwrap_or(0));
        return without_trailing_zeros(&format!("{number:.decimals$}")).to_owned();
    }
    match usize::try_from(exponent)
        .ok()
        .and_then(|exponent| last_digit.checked_sub(exponent))
    {
        Some(decimals) => without_trailing_zeros(&format!("{number:.decimals$}")).to_owned(),
        None => format!(
            "{}e{}{:02}",
            without_trailing_zeros(digits),
            if exponent < 0 { '-' } else { '+' },
            exponent.unsigned_abs()
        ),
    }
}

fn without_trailing_zeros(number: &str) -> &str {
    if number.contains('.') {
        number.trim_end_matches('0').trim_end_matches('.')
    } else {
        number
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::byte_store::ProducedInMemory;

    struct Held(Vec<u8>);

    impl ObjectBytes for Held {
        fn length(&self) -> u64 {
            self.0.as_slice().length()
        }

        fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
            self.0.as_slice().read_at(offset, into)
        }
    }

    #[test]
    fn a_token_is_charged_before_it_is_written() {
        let tokens = [&[1, 0, 0, 0], vec![FIRST_OPERATOR; 10_000].as_slice()].concat();
        let script: Rc<dyn ObjectBytes> = Rc::new(Held(tokens));
        let work = WorkMeter::allowing(1_000);
        let mut production = ProducedInMemory::default();
        assert!(
            rendered(
                &script,
                &work,
                Strings::ByteForACharacter,
                u64::MAX,
                &mut production
            )
            .is_err()
        );
        assert!(work.spent() <= 1_000);
    }
}
