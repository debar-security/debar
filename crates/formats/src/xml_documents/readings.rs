use debar_matching::WorkMeter;
use debar_platform::input::InputError;

use crate::byte_store::Production;
use crate::deflate_decoder::DeflateDecoder;
use crate::module::{ModuleError, ObjectWindow};
use crate::object::Object;
use crate::xml::strict::NumbersOfReferences;
use crate::xml::text::{Markup, TextOfAnElement};
use crate::xml_documents::base64_text::{
    ReadingOfTheReference, ReferenceSurvey, WholeDecoder, WholeReading,
};
use crate::xml_documents::inflating::{Inflating, InflatingEnd};

const FEWEST_LETTERS_FOR_A_SPACE_IN_BASE64: u64 = 16;
pub const FEWEST_DIGITS_OF_CONTENT_NOT_SAID_TO_BE_BASE64: u64 = 64;
const WRITTEN_AT_ONCE: usize = 4 * 1024;
const BYTES_SURVEYED_FOR_A_UNIT: u64 = 1;
const BYTES_DECODED_FOR_A_UNIT: u64 = 1;
const UNITS_FOR_A_PIECE: u64 = 4;
const UNITS_FOR_A_READING: u64 = 44;

pub struct Source<'a, 'o> {
    pub object: &'a Object<'o>,
    pub windows: &'a [ObjectWindow],
    pub markup: Markup,
    pub numbers: NumbersOfReferences,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Surveyed {
    pub whole: WholeReading,
    pub by_the_reference: Option<ReadingOfTheReference>,
    pub text_length: u64,
    pub holds_bytes_past_ascii: bool,
    pub blank: bool,
    pub is_a_number_in_hexadecimal: bool,
    first: Option<u8>,
    last: Option<u8>,
}

impl Surveyed {
    pub const fn is_spaced_as_words(&self) -> bool {
        self.text_length
            .saturating_sub(self.whole.digits)
            .saturating_mul(FEWEST_LETTERS_FOR_A_SPACE_IN_BASE64)
            > self.whole.digits
    }

    pub const fn is_a_placeholder(&self) -> bool {
        self.whole.digits < FEWEST_DIGITS_OF_CONTENT_NOT_SAID_TO_BE_BASE64
            && matches!(
                (self.first, self.last),
                (Some(b'$' | b'{' | b'#'), Some(b'}'))
                    | (Some(b'$'), Some(b'$'))
                    | (Some(b'%'), Some(b'%'))
                    | (Some(b'@'), Some(b'@'))
                    | (Some(b'['), Some(b']'))
            )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Coding {
    TheTextItself,
    TheWholeBase64,
    Base64AsTheReferenceReadsIt(ReadingOfTheReference),
}

struct Gathered<'p> {
    held: Vec<u8>,
    into: &'p mut dyn FnMut(&[u8]) -> Result<(), ModuleError>,
}

impl Gathered<'_> {
    fn put(&mut self, bytes: &[u8]) -> Result<(), ModuleError> {
        self.held.extend_from_slice(bytes);
        if self.held.len() >= WRITTEN_AT_ONCE {
            (self.into)(&self.held)?;
            self.held.clear();
        }
        Ok(())
    }
}

impl Source<'_, '_> {
    fn each_piece<E: From<InputError>>(
        &self,
        each: &mut dyn FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<(), E> {
        for window in self.windows {
            self.object
                .work()
                .charge_within_the_budget(UNITS_FOR_A_READING)?;
            TextOfAnElement::new(self.object.clone(), *window, self.markup, self.numbers)
                .each_piece(each)?;
        }
        Ok(())
    }

    fn charge(&self, bytes: usize, bytes_for_a_unit: u64) -> Result<(), InputError> {
        charge(&self.object.work(), bytes, bytes_for_a_unit)
    }

    pub fn surveyed(&self) -> Result<Surveyed, InputError> {
        let mut whole = WholeDecoder::default();
        let mut reference = ReferenceSurvey::new();
        let mut surveyed = Surveyed {
            blank: true,
            is_a_number_in_hexadecimal: true,
            ..Surveyed::default()
        };
        self.each_piece::<InputError>(&mut |text| {
            self.charge(text.len(), BYTES_SURVEYED_FOR_A_UNIT)?;
            surveyed.text_length = surveyed
                .text_length
                .saturating_add(u64::try_from(text.len()).unwrap_or(u64::MAX));
            surveyed.holds_bytes_past_ascii |= !text.is_ascii();
            let mut shown = text.iter().filter(|byte| !byte.is_ascii_whitespace());
            if surveyed.first.is_none() {
                surveyed.first = shown.next().copied();
            }
            surveyed.last = shown.next_back().copied().or(surveyed.last);
            surveyed.blank = surveyed.blank && text.iter().all(u8::is_ascii_whitespace);
            surveyed.is_a_number_in_hexadecimal =
                surveyed.is_a_number_in_hexadecimal && text.iter().all(u8::is_ascii_hexdigit);
            reference.read(text);
            whole.decode(text, &mut |_| Ok(()))
        })?;
        surveyed.whole = whole.finish::<InputError>(&mut |_| Ok(()))?;
        surveyed.by_the_reference = reference.finish();
        Ok(surveyed)
    }

    pub fn decode_into(
        &self,
        coding: Coding,
        into: &mut dyn FnMut(&[u8]) -> Result<(), ModuleError>,
    ) -> Result<(), ModuleError> {
        let mut gathered = Gathered {
            held: Vec::new(),
            into,
        };
        match coding {
            Coding::TheTextItself => self.each_piece::<ModuleError>(&mut |text| {
                self.charge(text.len(), BYTES_DECODED_FOR_A_UNIT)?;
                gathered.put(text)
            })?,
            Coding::TheWholeBase64 => self.decode_from(0, u64::MAX, &mut gathered)?,
            Coding::Base64AsTheReferenceReadsIt(reading) => {
                self.decode_from(reading.starts_at, reading.length, &mut gathered)?;
            }
        }
        (gathered.into)(&gathered.held)
    }

    fn decode_from(
        &self,
        starts_at: u64,
        length: u64,
        gathered: &mut Gathered<'_>,
    ) -> Result<(), ModuleError> {
        let mut to_pass = starts_at;
        let mut left = length;
        let mut decoder = WholeDecoder::default();
        let mut put = |decoded: &[u8]| {
            let kept = usize::try_from(left)
                .unwrap_or(usize::MAX)
                .min(decoded.len());
            left = left.saturating_sub(u64::try_from(kept).unwrap_or(0));
            gathered.put(decoded.get(..kept).unwrap_or_default())
        };
        self.each_piece::<ModuleError>(&mut |text| {
            self.charge(text.len(), BYTES_DECODED_FOR_A_UNIT)?;
            let passed = usize::try_from(to_pass)
                .unwrap_or(usize::MAX)
                .min(text.len());
            to_pass = to_pass.saturating_sub(u64::try_from(passed).unwrap_or(0));
            decoder.decode(text.get(passed..).unwrap_or_default(), &mut put)
        })?;
        decoder.finish(&mut put)?;
        Ok(())
    }

    pub fn inflate_into(
        &self,
        coding: Coding,
        most_written: Option<u64>,
        production: &mut dyn Production,
    ) -> Result<InflatedRun, ModuleError> {
        let mut inflating = Inflating::new(
            DeflateDecoder::raw(self.object.work()),
            most_written,
            production,
            self.object.work(),
        );
        self.decode_into(coding, &mut |compressed| inflating.read(compressed))?;
        let after_the_end = inflating.input_after_the_end;
        Ok(InflatedRun {
            ended: inflating.finish()?,
            after_the_end,
        })
    }
}

pub struct InflatedRun {
    pub ended: InflatingEnd,
    pub after_the_end: u64,
}

fn charge(work: &WorkMeter, bytes: usize, bytes_for_a_unit: u64) -> Result<(), InputError> {
    work.charge_within_the_budget(
        u64::try_from(bytes)
            .unwrap_or(u64::MAX)
            .div_ceil(bytes_for_a_unit)
            .saturating_add(UNITS_FOR_A_PIECE),
    )
}
