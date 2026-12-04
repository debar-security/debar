use std::collections::VecDeque;

use debar_platform::input::{InputError, ObjectBytes};

use crate::object::Object;
use crate::pulled::{Pull, Reading, WindowSource};
use crate::seven_zip::coder_bytes::{CoderBytes, CoderSource};
use crate::seven_zip::folder::MainCoder;
use crate::seven_zip::folder_bytes::{Ending, PackedStream};
use crate::seven_zip::opening::LARGEST_ALLOCATION;

const PIECE_BYTES: u64 = 64 * 1024;
const PROBABILITIES: usize = 256 + 2;
const AFTER_A_NEAR_JUMP: usize = 256;
const AFTER_A_CONDITIONAL_JUMP: usize = 257;
const PROBABILITY_BITS: u32 = 11;
const FIRST_PROBABILITY: u16 = 1 << (PROBABILITY_BITS - 1);
const WHOLE_PROBABILITY: u16 = 1 << PROBABILITY_BITS;
const PROBABILITY_MOVE_BITS: u32 = 5;
const NORMALISED_RANGE: u32 = 1 << 24;
const RANGE_CODER_START_BYTES: usize = 5;
const CALL: u8 = 0xe8;
const NEAR_JUMP: u8 = 0xe9;
const CONDITIONAL_JUMP_ESCAPE: u8 = 0x0f;
const CONDITIONAL_JUMP_HIGH: u8 = 0x80;
const TARGET_BYTES: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubStream {
    pub coder: MainCoder,
    pub packed: PackedStream,
    pub length: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FourStreamSource {
    pub jumps: SubStream,
    pub calls: SubStream,
    pub main: SubStream,
    pub range: PackedStream,
    pub length: u64,
    pub largest_history: u64,
}

impl FourStreamSource {
    pub fn decoder_memory(self) -> u64 {
        [self.jumps, self.calls, self.main]
            .into_iter()
            .map(|sub_stream| self.coder_source(sub_stream).decoder_memory())
            .fold(self.largest_history, u64::saturating_add)
    }

    const fn coder_source(self, sub_stream: SubStream) -> CoderSource {
        CoderSource {
            main: Some(sub_stream.coder),
            branches: None,
            packed: sub_stream.packed,
            length: sub_stream.length,
            largest_history: self.largest_history,
        }
    }
}

pub struct FourStreamBytes<'o> {
    archive: Object<'o>,
    source: FourStreamSource,
    reading: Reading,
    produced: u64,
    stage: Stage<'o>,
    ending: Ending,
    ended_short: bool,
    failed_then_cut_by_the_history: bool,
}

enum Stage<'o> {
    Unchecked,
    Zeros,
    Converting(Box<Conversion<'o>>),
    AfterTheConversion(Box<AfterTheConversion<'o>>),
    Ended,
}

struct Conversion<'o> {
    main: SubStreamBytes<'o>,
    calls: SubStreamBytes<'o>,
    jumps: SubStreamBytes<'o>,
    range_coded: SubStreamBytes<'o>,
    probabilities: [u16; PROBABILITIES],
    range: u32,
    code: u32,
    previous: u8,
    tail_start: u64,
    length: u64,
    main_length: u64,
    main_at: u64,
    main_ahead: Option<u8>,
    overwritten: VecDeque<u8>,
    overwritten_from: u64,
    largest_history: u64,
}

struct AfterTheConversion<'o> {
    tail_start: u64,
    main: SubStreamBytes<'o>,
}

struct SubStreamBytes<'o> {
    bytes: Box<dyn Pull + 'o>,
    held: Vec<u8>,
    taken: usize,
    left: u64,
    outgrown: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Filled {
    Going,
    MainOutgrown,
}

enum Converted {
    Going,
    Whole,
    Failed,
    HistoryOutgrown,
}

impl<'o> FourStreamBytes<'o> {
    pub const fn new(archive: Object<'o>, source: FourStreamSource, reading: Reading) -> Self {
        Self {
            archive,
            source,
            reading,
            produced: 0,
            stage: Stage::Unchecked,
            ending: Ending::Going,
            ended_short: false,
            failed_then_cut_by_the_history: false,
        }
    }

    pub const fn ending(&self) -> Ending {
        self.ending
    }

    pub const fn ended_short(&self) -> bool {
        self.ended_short
    }

    pub const fn failed_then_cut_by_the_history(&self) -> bool {
        self.failed_then_cut_by_the_history
    }

    pub fn only_zeros_left(&self) -> Option<u64> {
        matches!(self.stage, Stage::Zeros).then(|| self.source.length.saturating_sub(self.produced))
    }

    fn check(&mut self) -> Result<(), InputError> {
        self.stage = self.checked()?;
        self.ending = match self.stage {
            Stage::Zeros | Stage::AfterTheConversion(_) => Ending::Failed,
            Stage::Ended if self.ending == Ending::Going => Ending::Whole,
            Stage::Unchecked | Stage::Converting(_) | Stage::Ended => self.ending,
        };
        Ok(())
    }

    fn checked(&mut self) -> Result<Stage<'o>, InputError> {
        for sub_stream in [self.source.jumps, self.source.calls] {
            match self.decoded_through(sub_stream)? {
                Ending::Whole => {}
                Ending::Going | Ending::Failed => return Ok(Stage::Zeros),
                Ending::HistoryOutgrown => return Ok(self.outgrown()),
            }
        }
        match self.decoded_through(self.source.main)? {
            Ending::Whole | Ending::HistoryOutgrown => {}
            Ending::Going | Ending::Failed => return self.after_the_conversion(0),
        }
        let range = self.source.range;
        let range_held = range.length <= LARGEST_ALLOCATION
            && range
                .offset
                .checked_add(range.length)
                .is_some_and(|end| end <= self.archive.length());
        if !range_held {
            return self.after_the_conversion(0);
        }
        let mut conversion = Box::new(Conversion {
            main: self.sub_stream_bytes(self.source.main),
            calls: self.sub_stream_bytes(self.source.calls),
            jumps: self.sub_stream_bytes(self.source.jumps),
            range_coded: SubStreamBytes::new(
                Box::new(WindowSource::new(
                    self.archive.clone(),
                    range.offset,
                    range.length,
                    self.reading,
                )),
                range.length,
            ),
            probabilities: [FIRST_PROBABILITY; PROBABILITIES],
            range: u32::MAX,
            code: 0,
            previous: 0,
            tail_start: self.tail_start(),
            length: self.source.length,
            main_length: self.source.main.length,
            main_at: 0,
            main_ahead: None,
            overwritten: VecDeque::new(),
            overwritten_from: 0,
            largest_history: self.source.largest_history,
        });
        for _ in 0..RANGE_CODER_START_BYTES {
            let Some(byte) = conversion.range_coded.next_byte()? else {
                drop(conversion);
                return self.after_the_conversion(0);
            };
            conversion.code = conversion.code << 8 | u32::from(byte);
        }
        if self.source.length == 0 {
            return Ok(Stage::Ended);
        }
        Ok(Stage::Converting(conversion))
    }

    fn outgrown(&mut self) -> Stage<'o> {
        self.ending = Ending::HistoryOutgrown;
        Stage::Ended
    }

    const fn tail_start(&self) -> u64 {
        self.source.length.saturating_sub(self.source.main.length)
    }

    fn decoded_through(&mut self, sub_stream: SubStream) -> Result<Ending, InputError> {
        let mut bytes = CoderBytes::new(
            self.archive.clone(),
            self.coder_source(sub_stream),
            self.reading,
        );
        let mut fresh = Vec::new();
        while bytes.pull(&mut fresh)? {
            fresh.clear();
            if bytes.only_zeros_left().is_some() {
                break;
            }
        }
        self.ended_short |= bytes.ended_short();
        Ok(bytes.ending())
    }

    const fn coder_source(&self, sub_stream: SubStream) -> CoderSource {
        self.source.coder_source(sub_stream)
    }

    fn sub_stream_bytes(&self, sub_stream: SubStream) -> SubStreamBytes<'o> {
        SubStreamBytes::new(
            Box::new(CoderBytes::new(
                self.archive.clone(),
                self.coder_source(sub_stream),
                Reading::Again,
            )),
            sub_stream.length,
        )
    }

    fn after_the_conversion(&self, failed_at: u64) -> Result<Stage<'o>, InputError> {
        let tail_start = self.tail_start();
        let mut main = self.sub_stream_bytes(self.source.main);
        main.skip(failed_at.saturating_sub(tail_start))?;
        Ok(Stage::AfterTheConversion(Box::new(AfterTheConversion {
            tail_start,
            main,
        })))
    }

    fn next_piece(&mut self, piece: &mut Vec<u8>, wanted: u64) -> Result<(), InputError> {
        let at = self.produced;
        let converted = match &mut self.stage {
            Stage::Unchecked | Stage::Ended => return Ok(()),
            Stage::Zeros => {
                piece.resize(usize::try_from(wanted).unwrap_or(0), 0);
                return Ok(());
            }
            Stage::AfterTheConversion(after) => {
                if after.fill(piece, at, wanted)? == Filled::MainOutgrown {
                    self.failed_then_cut_by_the_history = true;
                    self.stage = Stage::Ended;
                }
                return Ok(());
            }
            Stage::Converting(conversion) => conversion.convert(piece, at, wanted)?,
        };
        match converted {
            Converted::Going => {}
            Converted::Whole => {
                self.ending = Ending::Whole;
                self.stage = Stage::Ended;
            }
            Converted::Failed => {
                self.ending = Ending::Failed;
                let failed_at = at.saturating_add(piece.as_slice().length());
                self.stage = Stage::Ended;
                self.stage = self.after_the_conversion(failed_at)?;
            }
            Converted::HistoryOutgrown => {
                self.ending = Ending::HistoryOutgrown;
                self.stage = Stage::Ended;
            }
        }
        Ok(())
    }

    fn finished(&self) -> bool {
        self.produced >= self.source.length || matches!(self.stage, Stage::Ended)
    }
}

impl Pull for FourStreamBytes<'_> {
    fn pull(&mut self, into: &mut Vec<u8>) -> Result<bool, InputError> {
        if matches!(self.stage, Stage::Unchecked) {
            self.check()?;
        }
        if self.finished() {
            return Ok(false);
        }
        let wanted = self
            .source
            .length
            .saturating_sub(self.produced)
            .min(PIECE_BYTES);
        let mut piece = Vec::new();
        self.next_piece(&mut piece, wanted)?;
        self.archive.charge_decoded(piece.len())?;
        self.produced = self.produced.saturating_add(piece.as_slice().length());
        into.append(&mut piece);
        Ok(true)
    }
}

impl Conversion<'_> {
    fn convert(
        &mut self,
        piece: &mut Vec<u8>,
        at: u64,
        wanted: u64,
    ) -> Result<Converted, InputError> {
        let mut out_at = at;
        while piece.as_slice().length() < wanted {
            let converted = self.next_byte_of_main(piece, &mut out_at)?;
            if !matches!(converted, Converted::Going) {
                return Ok(converted);
            }
        }
        Ok(if out_at >= self.length {
            Converted::Whole
        } else {
            Converted::Going
        })
    }

    fn next_byte_of_main(
        &mut self,
        piece: &mut Vec<u8>,
        out_at: &mut u64,
    ) -> Result<Converted, InputError> {
        let whole_length = self.length;
        if *out_at >= whole_length {
            return Ok(Converted::Whole);
        }
        if self.main_at >= self.main_length {
            return Ok(Converted::Failed);
        }
        let Some(byte) = self.main_byte(*out_at)? else {
            return Ok(if self.main.outgrown {
                Converted::HistoryOutgrown
            } else {
                Converted::Failed
            });
        };
        self.written(piece, out_at, byte);
        self.advance_main();
        if !self.history_fits() {
            return Ok(Converted::HistoryOutgrown);
        }
        let previous = self.previous;
        if !branches(previous, byte) {
            self.previous = byte;
            return Ok(Converted::Going);
        }
        if *out_at >= whole_length {
            return Ok(Converted::Whole);
        }
        let probability = match byte {
            CALL => usize::from(previous),
            NEAR_JUMP => AFTER_A_NEAR_JUMP,
            _ => AFTER_A_CONDITIONAL_JUMP,
        };
        let Some(converted) = self.decoded_bit(probability)? else {
            return Ok(Converted::Failed);
        };
        if !converted {
            self.previous = byte;
            return Ok(Converted::Going);
        }
        let targets = if byte == CALL {
            &mut self.calls
        } else {
            &mut self.jumps
        };
        let Some(target) = targets.next_target()? else {
            return Ok(Converted::Failed);
        };
        let relative = u32::from_be_bytes(target).wrapping_sub(
            u32::try_from(*out_at & u64::from(u32::MAX))
                .unwrap_or(0)
                .wrapping_add(u32::try_from(TARGET_BYTES).unwrap_or(0)),
        );
        for written in relative.to_le_bytes() {
            if self.outgrows_the_history(*out_at) {
                return Ok(Converted::HistoryOutgrown);
            }
            self.written(piece, out_at, written);
            if *out_at >= whole_length {
                return Ok(Converted::Whole);
            }
            self.previous = written;
        }
        Ok(Converted::Going)
    }

    fn main_byte(&mut self, out_at: u64) -> Result<Option<u8>, InputError> {
        if self.main_ahead.is_none() {
            self.main_ahead = self.main.next_byte()?;
        }
        let read_at = self.tail_start.saturating_add(self.main_at);
        if read_at < out_at
            && let Some(overwritten) = read_at
                .checked_sub(self.overwritten_from)
                .and_then(|index| usize::try_from(index).ok())
                .and_then(|index| self.overwritten.get(index))
        {
            return Ok(Some(*overwritten));
        }
        Ok(self.main_ahead)
    }

    fn advance_main(&mut self) {
        self.main_at = self.main_at.saturating_add(1);
        self.main_ahead = None;
        let still_read_from = self.tail_start.saturating_add(self.main_at);
        while self.overwritten_from < still_read_from && self.overwritten.pop_front().is_some() {
            self.overwritten_from = self.overwritten_from.saturating_add(1);
        }
    }

    fn written(&mut self, piece: &mut Vec<u8>, out_at: &mut u64, byte: u8) {
        piece.push(byte);
        if *out_at >= self.tail_start.saturating_add(self.main_at) {
            if self.overwritten.is_empty() {
                self.overwritten_from = *out_at;
            }
            self.overwritten.push_back(byte);
        }
        *out_at = out_at.saturating_add(1);
    }

    fn outgrows_the_history(&self, out_at: u64) -> bool {
        let overwrites = out_at >= self.tail_start.saturating_add(self.main_at);
        overwrites
            && u64::try_from(self.overwritten.len()).unwrap_or(u64::MAX) >= self.largest_history
    }

    fn history_fits(&self) -> bool {
        u64::try_from(self.overwritten.len()).unwrap_or(u64::MAX) <= self.largest_history
    }

    fn decoded_bit(&mut self, index: usize) -> Result<Option<bool>, InputError> {
        let Some(probability) = self.probabilities.get_mut(index) else {
            return Ok(None);
        };
        let held = *probability;
        let bound = (self.range >> PROBABILITY_BITS).wrapping_mul(u32::from(held));
        let bit = if self.code < bound {
            self.range = bound;
            *probability = held
                .saturating_add(WHOLE_PROBABILITY.saturating_sub(held) >> PROBABILITY_MOVE_BITS);
            false
        } else {
            self.range = self.range.wrapping_sub(bound);
            self.code = self.code.wrapping_sub(bound);
            *probability = held.saturating_sub(held >> PROBABILITY_MOVE_BITS);
            true
        };
        if self.range < NORMALISED_RANGE {
            let Some(byte) = self.range_coded.next_byte()? else {
                return Ok(None);
            };
            self.range <<= 8;
            self.code = self.code << 8 | u32::from(byte);
        }
        Ok(Some(bit))
    }
}

const fn branches(previous: u8, byte: u8) -> bool {
    byte & 0xfe == CALL
        || (previous == CONDITIONAL_JUMP_ESCAPE && byte & 0xf0 == CONDITIONAL_JUMP_HIGH)
}

impl AfterTheConversion<'_> {
    fn fill(&mut self, piece: &mut Vec<u8>, at: u64, wanted: u64) -> Result<Filled, InputError> {
        let zeros = self.tail_start.saturating_sub(at).min(wanted);
        piece.resize(usize::try_from(zeros).unwrap_or(0), 0);
        while piece.as_slice().length() < wanted {
            let Some(byte) = self.main.next_byte()? else {
                if self.main.outgrown {
                    return Ok(Filled::MainOutgrown);
                }
                piece.resize(usize::try_from(wanted).unwrap_or(0), 0);
                break;
            };
            piece.push(byte);
        }
        Ok(Filled::Going)
    }
}

impl<'o> SubStreamBytes<'o> {
    fn new(bytes: Box<dyn Pull + 'o>, length: u64) -> Self {
        Self {
            bytes,
            held: Vec::new(),
            taken: 0,
            left: length,
            outgrown: false,
        }
    }

    fn next_byte(&mut self) -> Result<Option<u8>, InputError> {
        if self.left == 0 {
            return Ok(None);
        }
        while self.taken >= self.held.len() {
            self.held.clear();
            self.taken = 0;
            if !self.bytes.pull(&mut self.held)? {
                self.outgrown = true;
                return Ok(None);
            }
        }
        let byte = self.held.get(self.taken).copied();
        self.taken = self.taken.saturating_add(1);
        self.left = self.left.saturating_sub(1);
        Ok(byte)
    }

    fn next_target(&mut self) -> Result<Option<[u8; TARGET_BYTES]>, InputError> {
        if self.left < u64::try_from(TARGET_BYTES).unwrap_or(u64::MAX) {
            return Ok(None);
        }
        let mut target = [0u8; TARGET_BYTES];
        for byte in &mut target {
            let Some(next) = self.next_byte()? else {
                return Ok(None);
            };
            *byte = next;
        }
        Ok(Some(target))
    }

    fn skip(&mut self, count: u64) -> Result<(), InputError> {
        for _ in 0..count {
            if self.next_byte()?.is_none() {
                break;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

    use std::cell::Cell;
    use std::io::Write as _;
    use std::rc::Rc;

    use debar_matching::WorkMeter;
    use debar_platform::input::InputError;
    use lzma_rust2::filter::bcj2::{Bcj2Options, Bcj2Writer};

    use super::{FourStreamBytes, FourStreamSource, SubStream};
    use crate::object::Object;
    use crate::pulled::{Pull, PullFactory, Reading, Regenerated};
    use crate::seven_zip::folder::MainCoder;
    use crate::seven_zip::folder_bytes::Ending;
    use crate::seven_zip::folder_bytes::PackedStream;

    const PIECE: usize = 64 * 1024;
    const CALLS: usize = 256 * 1024;
    const LARGEST_HISTORY: u64 = 64 << 20;

    struct Pieces {
        bytes: Rc<Vec<u8>>,
        at: usize,
        pulled: Rc<Cell<u64>>,
    }

    impl Pull for Pieces {
        fn pull(&mut self, into: &mut Vec<u8>) -> Result<bool, InputError> {
            let end = (self.at + PIECE).min(self.bytes.len());
            if self.at >= end {
                return Ok(false);
            }
            into.extend_from_slice(&self.bytes[self.at..end]);
            self.pulled
                .set(self.pulled.get() + u64::try_from(end - self.at).unwrap());
            self.at = end;
            Ok(true)
        }
    }

    fn stored(offset: usize, bytes: &[u8]) -> SubStream {
        let length = u64::try_from(bytes.len()).unwrap();
        SubStream {
            coder: MainCoder::Copy,
            packed: PackedStream {
                offset: u64::try_from(offset).unwrap(),
                length,
            },
            length,
        }
    }

    fn pulled_from_the_parent(calls: usize) -> u64 {
        let contents = [0xe8; 5].repeat(calls);
        let options = Bcj2Options {
            uncompressed_size: None,
            relative_limit: Bcj2Options::RELATIVE_LIMIT_MAX,
        };
        let mut writer = Bcj2Writer::new(std::array::from_fn(|_| Vec::new()), &options).unwrap();
        writer.write_all(&contents).unwrap();
        let [main, call_targets, jump_targets, range_coded] = writer.finish().unwrap();
        let range_at = main.len();
        let calls_at = range_at + range_coded.len();
        let jumps_at = calls_at + call_targets.len();
        let source = FourStreamSource {
            jumps: stored(jumps_at, &jump_targets),
            calls: stored(calls_at, &call_targets),
            main: stored(0, &main),
            range: PackedStream {
                offset: u64::try_from(range_at).unwrap(),
                length: u64::try_from(range_coded.len()).unwrap(),
            },
            length: u64::try_from(contents.len()).unwrap(),
            largest_history: LARGEST_HISTORY,
        };
        let archive = Rc::new([main, range_coded, call_targets, jump_targets].concat());
        let length = u64::try_from(archive.len()).unwrap();
        let pulled = Rc::new(Cell::new(0));
        let counted = Rc::clone(&pulled);
        let factory: PullFactory<'static> = Box::new(move || {
            Box::new(Pieces {
                bytes: Rc::clone(&archive),
                at: 0,
                pulled: Rc::clone(&counted),
            })
        });
        let object = Object::regenerable(
            Box::new(Regenerated::new(factory, length)),
            WorkMeter::unlimited(),
        );
        let mut bytes = FourStreamBytes::new(object, source, Reading::Again);
        let mut decoded = Vec::new();
        while bytes.pull(&mut decoded).unwrap() {}
        assert_eq!(decoded, contents);
        pulled.get()
    }

    #[test]
    fn a_bcj2_folder_whose_main_stream_fails_ends_failed_with_zeros_where_the_main_stream_failed() {
        let contents = [0xe8; 5].repeat(1024);
        let options = Bcj2Options {
            uncompressed_size: None,
            relative_limit: Bcj2Options::RELATIVE_LIMIT_MAX,
        };
        let mut writer = Bcj2Writer::new(std::array::from_fn(|_| Vec::new()), &options).unwrap();
        writer.write_all(&contents).unwrap();
        let [main, call_targets, jump_targets, range_coded] = writer.finish().unwrap();
        let range_at = main.len();
        let calls_at = range_at + range_coded.len();
        let jumps_at = calls_at + call_targets.len();
        let mut stored_short = stored(0, &main);
        stored_short.packed.length -= 1;
        let source = FourStreamSource {
            jumps: stored(jumps_at, &jump_targets),
            calls: stored(calls_at, &call_targets),
            main: stored_short,
            range: PackedStream {
                offset: u64::try_from(range_at).unwrap(),
                length: u64::try_from(range_coded.len()).unwrap(),
            },
            length: u64::try_from(contents.len()).unwrap(),
            largest_history: LARGEST_HISTORY,
        };
        let archive = [main, range_coded, call_targets, jump_targets].concat();
        let object = Object::held(archive, WorkMeter::unlimited());
        let mut bytes = FourStreamBytes::new(object, source, Reading::First);
        let mut decoded = Vec::new();
        while bytes.pull(&mut decoded).unwrap() {}

        assert_eq!(bytes.ending(), Ending::Failed);
        assert_eq!(decoded, vec![0; contents.len()]);
    }

    #[test]
    fn a_bcj2_folder_whose_conversion_keeps_exactly_the_largest_history_decodes_whole() {
        let contents: Vec<u8> = (0..4096u32)
            .map(|at| b'a' + u8::try_from(at % 23).unwrap())
            .collect();
        let options = Bcj2Options {
            uncompressed_size: None,
            relative_limit: Bcj2Options::RELATIVE_LIMIT_MAX,
        };
        let mut writer = Bcj2Writer::new(std::array::from_fn(|_| Vec::new()), &options).unwrap();
        writer.write_all(&contents).unwrap();
        let [main, call_targets, jump_targets, range_coded] = writer.finish().unwrap();
        assert_eq!(main.len(), contents.len());
        let range_at = main.len();
        let calls_at = range_at + range_coded.len();
        let jumps_at = calls_at + call_targets.len();
        let source = FourStreamSource {
            jumps: stored(jumps_at, &jump_targets),
            calls: stored(calls_at, &call_targets),
            main: stored(0, &main),
            range: PackedStream {
                offset: u64::try_from(range_at).unwrap(),
                length: u64::try_from(range_coded.len()).unwrap(),
            },
            length: u64::try_from(contents.len()).unwrap(),
            largest_history: 0,
        };
        let archive = [main, range_coded, call_targets, jump_targets].concat();
        let object = Object::held(archive, WorkMeter::unlimited());
        let mut bytes = FourStreamBytes::new(object, source, Reading::First);
        let mut decoded = Vec::new();
        while bytes.pull(&mut decoded).unwrap() {}

        assert_eq!(bytes.ending(), Ending::Whole);
        assert_eq!(decoded, contents);
    }

    #[test]
    fn a_bcj2_folder_stops_before_the_byte_that_would_outgrow_its_history() {
        let contents = [0xe8, 0, 0, 0, 0].repeat(1024);
        let options = Bcj2Options {
            uncompressed_size: None,
            relative_limit: Bcj2Options::RELATIVE_LIMIT_MAX,
        };
        let mut writer = Bcj2Writer::new(std::array::from_fn(|_| Vec::new()), &options).unwrap();
        writer.write_all(&contents).unwrap();
        let [main, call_targets, jump_targets, range_coded] = writer.finish().unwrap();
        let range_at = main.len();
        let calls_at = range_at + range_coded.len();
        let jumps_at = calls_at + call_targets.len();
        let decoded_with = |largest_history: u64| {
            let source = FourStreamSource {
                jumps: stored(jumps_at, &jump_targets),
                calls: stored(calls_at, &call_targets),
                main: stored(0, &main),
                range: PackedStream {
                    offset: u64::try_from(range_at).unwrap(),
                    length: u64::try_from(range_coded.len()).unwrap(),
                },
                length: u64::try_from(main.len()).unwrap(),
                largest_history,
            };
            let archive = [
                main.clone(),
                range_coded.clone(),
                call_targets.clone(),
                jump_targets.clone(),
            ]
            .concat();
            let object = Object::held(archive, WorkMeter::unlimited());
            let mut bytes = FourStreamBytes::new(object, source, Reading::First);
            let mut decoded = Vec::new();
            while bytes.pull(&mut decoded).unwrap() {}
            (bytes.ending(), decoded.len())
        };

        assert_eq!(decoded_with(0), (Ending::HistoryOutgrown, 1));
        assert_eq!(decoded_with(1), (Ending::HistoryOutgrown, 2));
    }

    #[test]
    fn a_bcj2_folder_over_a_regenerated_archive_pulls_its_parent_linearly_in_its_size() {
        let smaller = pulled_from_the_parent(CALLS);
        let larger = pulled_from_the_parent(2 * CALLS);
        assert!(
            larger < 3 * smaller,
            "doubling the folder took the bytes pulled from its parent from {smaller} to {larger}"
        );
    }
}
