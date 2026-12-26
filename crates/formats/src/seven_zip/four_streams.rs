use std::collections::VecDeque;

use debar_matching::{DecodingWork, FourStreamsJoined};
use debar_platform::input::{InputError, ObjectBytes};

use crate::decoder_history::{DecoderMemory, HistoryCharged};
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::pulled::{Pull, Reading, WindowSource};
use crate::seven_zip::coder_bytes::{CoderBytes, CoderHistory, CoderSource, held_for_pieces_of};
use crate::seven_zip::folder::MainCoder;
use crate::seven_zip::folder_bytes::{Ending, PackedStream};
use crate::seven_zip::opening::LARGEST_ALLOCATION;

const PIECE_BYTES: u64 = 64 * 1024;
const OVERWRITTEN_GROWS_BY: u64 = 64 * 1024;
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
}

impl FourStreamSource {
    pub fn held_outside_the_decoder_memory(self) -> u64 {
        [self.jumps, self.calls, self.main]
            .into_iter()
            .map(|sub_stream| {
                held_for_pieces_of(sub_stream.length).saturating_add(
                    Self::coder_source(sub_stream).held_outside_the_decoder_memory(),
                )
            })
            .fold(held_for_pieces_of(self.range.length), u64::saturating_add)
    }

    const fn coder_source(sub_stream: SubStream) -> CoderSource {
        CoderSource {
            main: Some(sub_stream.coder),
            branches: None,
            packed: sub_stream.packed,
            length: sub_stream.length,
            history: CoderHistory::HeldInMemory,
        }
    }
}

pub struct FourStreamBytes<'o> {
    archive: Object<'o>,
    source: FourStreamSource,
    decoder_memory: DecoderMemory,
    reading: Reading,
    produced: u64,
    stage: Stage<'o>,
    ending: Ending,
    ended_short: bool,
    failed_then_cut_by_the_history: bool,
    packed_read: Vec<ObjectWindow>,
    converted_from: Option<ConvertedFrom>,
    read_apart: Option<Object<'o>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConvertedFrom {
    EveryByteOfItsStreams,
    PartOfItsStreams,
}

enum Stage<'o> {
    Unchecked,
    FailedToStart,
    Zeros,
    Converting(Box<Conversion<'o>>),
    Unsettled {
        converted: Converted,
        failed_at: u64,
    },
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
    decoder_memory: DecoderMemory,
    overwritten_charged: HistoryCharged,
    joined: FourStreamsJoined,
}

enum Settled<'o> {
    SubStreamFailed(Stage<'o>),
    Converted(Stage<'o>),
}

struct AfterTheConversion<'o> {
    tail_start: u64,
    main: SubStreamBytes<'o>,
}

struct SubStreamBytes<'o> {
    bytes: SubStreamSource<'o>,
    pulled: u64,
    held: Vec<u8>,
    taken: usize,
    left: u64,
    outgrown: bool,
}

enum SubStreamSource<'o> {
    Decoded(Box<CoderBytes<'o>>),
    Packed(Box<dyn Pull + 'o>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Filled {
    Going,
    MainOutgrown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Converted {
    Going,
    Whole,
    Failed,
    HistoryOutgrown,
}

impl<'o> FourStreamBytes<'o> {
    pub const fn new(
        archive: Object<'o>,
        source: FourStreamSource,
        reading: Reading,
        decoder_memory: DecoderMemory,
    ) -> Self {
        Self {
            archive,
            source,
            decoder_memory,
            reading,
            produced: 0,
            stage: Stage::Unchecked,
            ending: Ending::Going,
            ended_short: false,
            failed_then_cut_by_the_history: false,
            packed_read: Vec::new(),
            converted_from: None,
            read_apart: None,
        }
    }

    #[must_use]
    pub fn accounting_for_its_end_through(mut self, read_apart: Option<Object<'o>>) -> Self {
        self.read_apart = read_apart;
        self
    }

    pub const fn ending(&self) -> Ending {
        self.ending
    }

    pub fn packed_read(&self) -> Vec<ObjectWindow> {
        self.packed_read.clone()
    }

    pub const fn used_its_streams_up(&self) -> bool {
        matches!(
            self.converted_from,
            Some(ConvertedFrom::EveryByteOfItsStreams)
        )
    }

    fn note_what_was_converted(&mut self, conversion: &Conversion<'_>) {
        self.converted_from = Some(if conversion.used_its_streams_up() {
            ConvertedFrom::EveryByteOfItsStreams
        } else {
            ConvertedFrom::PartOfItsStreams
        });
        let range = self.source.range;
        self.packed_read.push(ObjectWindow {
            offset: range.offset,
            length: range.length.saturating_sub(conversion.range_coded.left),
        });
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

    fn start(&mut self) -> Result<(), InputError> {
        self.stage = self.started()?;
        Ok(())
    }

    fn started(&mut self) -> Result<Stage<'o>, InputError> {
        let range = self.source.range;
        let range_held = range.length <= LARGEST_ALLOCATION
            && range
                .offset
                .checked_add(range.length)
                .is_some_and(|end| end <= self.archive.length());
        if !range_held {
            return Ok(self.failed_to_start());
        }
        let mut conversion = Box::new(Conversion {
            main: self.sub_stream_bytes(self.source.main, self.reading),
            calls: self.sub_stream_bytes(self.source.calls, self.reading),
            jumps: self.sub_stream_bytes(self.source.jumps, self.reading),
            range_coded: SubStreamBytes::new(
                SubStreamSource::Packed(Box::new(WindowSource::new(
                    self.archive.clone(),
                    range.offset,
                    range.length,
                    self.reading,
                ))),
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
            overwritten_charged: self.decoder_memory.nothing_charged(),
            decoder_memory: self.decoder_memory.clone(),
            joined: FourStreamsJoined::default(),
        });
        for _ in 0..RANGE_CODER_START_BYTES {
            let Some(byte) = conversion.range_coded.next_byte()? else {
                return Ok(self.failed_to_start());
            };
            conversion.code = conversion.code << 8 | u32::from(byte);
        }
        if self.source.length == 0 {
            self.note_what_was_converted(&conversion);
            return Ok(self.unsettled(Converted::Whole, 0));
        }
        Ok(Stage::Converting(conversion))
    }

    fn failed_to_start(&mut self) -> Stage<'o> {
        self.ending = Ending::Failed;
        Stage::FailedToStart
    }

    fn unsettled(&mut self, converted: Converted, failed_at: u64) -> Stage<'o> {
        match converted {
            Converted::Failed => self.ending = Ending::Failed,
            Converted::HistoryOutgrown => self.ending = Ending::HistoryOutgrown,
            Converted::Going | Converted::Whole => {}
        }
        Stage::Unsettled {
            converted,
            failed_at,
        }
    }

    fn settle(&mut self, converted: Converted, failed_at: u64) -> Result<(), InputError> {
        let settled = self.settled(converted, failed_at, self.produced)?;
        self.settled_into(settled);
        Ok(())
    }

    fn settled_into(&mut self, settled: Settled<'o>) {
        let (Settled::SubStreamFailed(stage) | Settled::Converted(stage)) = settled;
        if matches!(stage, Stage::Zeros | Stage::AfterTheConversion(_)) {
            self.ending = Ending::Failed;
        }
        self.stage = stage;
    }

    fn settled(
        &mut self,
        converted: Converted,
        failed_at: u64,
        output_from: u64,
    ) -> Result<Settled<'o>, InputError> {
        for sub_stream in [self.source.jumps, self.source.calls] {
            match self.decoded_through(sub_stream)? {
                Ending::Whole => {}
                Ending::Going | Ending::Failed => {
                    return Ok(Settled::SubStreamFailed(Stage::Zeros));
                }
                Ending::HistoryOutgrown => return Ok(Settled::SubStreamFailed(self.outgrown())),
            }
        }
        match self.decoded_through(self.source.main)? {
            Ending::Whole | Ending::HistoryOutgrown => {}
            Ending::Going | Ending::Failed => {
                return Ok(Settled::SubStreamFailed(
                    self.after_the_conversion(output_from)?,
                ));
            }
        }
        Ok(Settled::Converted(match converted {
            Converted::Whole | Converted::Going => {
                if self.ending == Ending::Going {
                    self.ending = Ending::Whole;
                }
                Stage::Ended
            }
            Converted::Failed => self.after_the_conversion(failed_at)?,
            Converted::HistoryOutgrown => self.outgrown(),
        }))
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
            FourStreamSource::coder_source(sub_stream),
            Reading::Again,
            self.decoder_memory.clone(),
        )
        .accounting_for_its_end_through(self.read_apart.clone());
        let mut fresh = Vec::new();
        while bytes.pull(&mut fresh)? {
            fresh.clear();
            if bytes.only_zeros_left().is_some() {
                break;
            }
        }
        self.ended_short |= bytes.ended_short();
        self.packed_read.push(bytes.packed_read());
        Ok(bytes.ending())
    }

    fn sub_stream_bytes(&self, sub_stream: SubStream, reading: Reading) -> SubStreamBytes<'o> {
        SubStreamBytes::new(
            SubStreamSource::Decoded(Box::new(CoderBytes::new(
                self.archive.clone(),
                FourStreamSource::coder_source(sub_stream),
                reading,
                self.decoder_memory.clone(),
            ))),
            sub_stream.length,
        )
    }

    fn after_the_conversion(&self, failed_at: u64) -> Result<Stage<'o>, InputError> {
        Ok(Stage::AfterTheConversion(Box::new(
            self.following_the_conversion(failed_at)?,
        )))
    }

    fn following_the_conversion(
        &self,
        failed_at: u64,
    ) -> Result<AfterTheConversion<'o>, InputError> {
        let tail_start = self.tail_start();
        let mut main = self.sub_stream_bytes(self.source.main, Reading::Again);
        main.skip(failed_at.saturating_sub(tail_start))?;
        Ok(AfterTheConversion { tail_start, main })
    }

    fn next_piece(&mut self, piece: &mut Vec<u8>, wanted: u64) -> Result<(), InputError> {
        let at = self.produced;
        let converted = match &mut self.stage {
            Stage::Unchecked | Stage::Unsettled { .. } | Stage::Ended => return Ok(()),
            Stage::Zeros => {
                piece.resize(usize::try_from(wanted).unwrap_or(0), 0);
                return Ok(());
            }
            Stage::AfterTheConversion(after) => {
                self.archive
                    .charge_decoding(DecodingWork::JoinedFromFourStreams(FourStreamsJoined {
                        bytes_passed: wanted,
                        ..FourStreamsJoined::default()
                    }))?;
                if after.fill(piece, at, wanted)? == Filled::MainOutgrown {
                    self.failed_then_cut_by_the_history = true;
                    self.stage = Stage::Ended;
                }
                return Ok(());
            }
            Stage::FailedToStart => Converted::Failed,
            Stage::Converting(conversion) => {
                let converted = conversion.convert(piece, at, wanted)?;
                self.archive
                    .charge_decoding(DecodingWork::JoinedFromFourStreams(std::mem::take(
                        &mut conversion.joined,
                    )))?;
                converted
            }
        };
        if converted == Converted::Going {
            return Ok(());
        }
        if let Stage::Converting(conversion) = std::mem::replace(&mut self.stage, Stage::Ended) {
            self.note_what_was_converted(&conversion);
        }
        let failed_at = at.saturating_add(piece.as_slice().length());
        let ended_in_the_first_piece = at == 0;
        if !ended_in_the_first_piece || !self.streams_end_within_the_first_piece() {
            self.stage = self.unsettled(converted, failed_at);
            if ended_in_the_first_piece && converted == Converted::Failed {
                self.first_piece_as_if_every_stream_decodes(piece, failed_at, wanted)?;
            }
            return Ok(());
        }
        self.stage = Stage::Ended;
        let settled = self.settled(converted, failed_at, at)?;
        let output_replaced = matches!(settled, Settled::SubStreamFailed(_));
        self.settled_into(settled);
        if output_replaced || piece.is_empty() {
            piece.clear();
            return self.next_piece(piece, wanted);
        }
        Ok(())
    }

    fn nothing_left_to_settle(&self, converted: Converted) -> bool {
        converted == Converted::Failed && self.produced >= self.source.length
    }

    fn streams_end_within_the_first_piece(&self) -> bool {
        [self.source.jumps, self.source.calls, self.source.main]
            .iter()
            .try_fold(0u64, |declared, sub_stream| {
                declared.checked_add(sub_stream.length)
            })
            .is_some_and(|declared| declared <= PIECE_BYTES)
    }

    fn first_piece_as_if_every_stream_decodes(
        &mut self,
        piece: &mut Vec<u8>,
        failed_at: u64,
        wanted: u64,
    ) -> Result<(), InputError> {
        let mut rest = Vec::new();
        let filled = self.following_the_conversion(failed_at)?.fill(
            &mut rest,
            failed_at,
            wanted.saturating_sub(piece.as_slice().length()),
        )?;
        let first_piece_end = failed_at.saturating_add(rest.as_slice().length());
        piece.append(&mut rest);
        self.stage = match filled {
            Filled::MainOutgrown => {
                self.failed_then_cut_by_the_history = true;
                Stage::Ended
            }
            Filled::Going => Stage::Unsettled {
                converted: Converted::Failed,
                failed_at: first_piece_end,
            },
        };
        Ok(())
    }

    fn finished(&self) -> bool {
        match self.stage {
            Stage::Unchecked | Stage::FailedToStart | Stage::Unsettled { .. } => false,
            Stage::Ended => true,
            Stage::Zeros | Stage::Converting(_) | Stage::AfterTheConversion(_) => {
                self.produced >= self.source.length
            }
        }
    }
}

impl Pull for FourStreamBytes<'_> {
    fn pull(&mut self, into: &mut Vec<u8>) -> Result<bool, InputError> {
        if matches!(self.stage, Stage::Unchecked) {
            self.start()?;
        }
        if let Stage::Unsettled {
            converted,
            failed_at,
        } = self.stage
        {
            if self.nothing_left_to_settle(converted) {
                self.stage = Stage::Ended;
            } else {
                self.settle(converted, failed_at)?;
            }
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
    const fn used_its_streams_up(&self) -> bool {
        self.main.left == 0 && self.calls.left == 0 && self.jumps.left == 0
    }

    fn convert(
        &mut self,
        piece: &mut Vec<u8>,
        at: u64,
        wanted: u64,
    ) -> Result<Converted, InputError> {
        let mut out_at = at;
        while piece.as_slice().length() < wanted {
            self.pass_bytes_up_to_the_next_branch(piece, &mut out_at, wanted);
            if piece.as_slice().length() >= wanted {
                break;
            }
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

    fn pass_bytes_up_to_the_next_branch(
        &mut self,
        piece: &mut Vec<u8>,
        out_at: &mut u64,
        wanted: u64,
    ) {
        if self.main_ahead.is_some() || *out_at > self.tail_start.saturating_add(self.main_at) {
            return;
        }
        let room = wanted
            .saturating_sub(piece.as_slice().length())
            .min(self.length.saturating_sub(*out_at))
            .min(self.main_length.saturating_sub(self.main_at));
        let ahead = self.main.held_ahead(room);
        let mut previous = self.previous;
        let mut passed = 0usize;
        for byte in ahead {
            if branches(previous, *byte) {
                break;
            }
            previous = *byte;
            passed = passed.wrapping_add(1);
        }
        let run = ahead.get(..passed).unwrap_or_default();
        piece.extend_from_slice(run);
        let run = run.length();
        self.previous = previous;
        self.main.pass(passed);
        self.main_at = self.main_at.saturating_add(run);
        *out_at = out_at.saturating_add(run);
        self.joined.bytes_passed = self.joined.bytes_passed.saturating_add(run);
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
        self.advance_main();
        self.joined.bytes_weighed = self.joined.bytes_weighed.saturating_add(1);
        if self.outgrows_the_history(*out_at) {
            return Ok(Converted::HistoryOutgrown);
        }
        self.written(piece, out_at, byte);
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
        self.joined.targets = self.joined.targets.saturating_add(1);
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

    fn outgrows_the_history(&mut self, out_at: u64) -> bool {
        let overwrites = out_at >= self.tail_start.saturating_add(self.main_at);
        overwrites && !self.overwritten_held_to(self.overwritten.len().saturating_add(1))
    }

    fn overwritten_held_to(&mut self, length: usize) -> bool {
        let length = u64::try_from(length).unwrap_or(u64::MAX);
        let charged = self.overwritten_charged.bytes();
        if length <= charged {
            return true;
        }
        let grown = charged
            .saturating_mul(2)
            .max(OVERWRITTEN_GROWS_BY)
            .min(charged.saturating_add(self.decoder_memory.room_left()))
            .max(length);
        if self
            .decoder_memory
            .charged_more(&mut self.overwritten_charged, grown.saturating_sub(charged))
            .is_err()
        {
            return false;
        }
        let grown = usize::try_from(grown).unwrap_or(usize::MAX);
        self.overwritten
            .try_reserve_exact(grown.saturating_sub(self.overwritten.len()))
            .is_ok()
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
            let room = wanted.saturating_sub(piece.as_slice().length());
            let held = self.main.held_after_a_pull(room)?;
            if held.is_empty() {
                if self.main.outgrown {
                    return Ok(Filled::MainOutgrown);
                }
                piece.resize(usize::try_from(wanted).unwrap_or(0), 0);
                break;
            }
            piece.extend_from_slice(held);
            let copied = held.len();
            self.main.pass(copied);
        }
        Ok(Filled::Going)
    }
}

impl<'o> SubStreamBytes<'o> {
    fn new(bytes: SubStreamSource<'o>, length: u64) -> Self {
        Self {
            bytes,
            pulled: 0,
            held: Vec::new(),
            taken: 0,
            left: length,
            outgrown: false,
        }
    }

    fn held_ahead(&self, most: u64) -> &[u8] {
        let ahead = self.held.get(self.taken..).unwrap_or_default();
        let most = usize::try_from(most.min(self.left)).unwrap_or(usize::MAX);
        ahead.get(..most).unwrap_or(ahead)
    }

    fn held_after_a_pull(&mut self, most: u64) -> Result<&[u8], InputError> {
        self.pull_when_nothing_is_held()?;
        Ok(self.held_ahead(most))
    }

    fn pass(&mut self, bytes: usize) {
        self.taken = self.taken.saturating_add(bytes);
        self.left = self
            .left
            .saturating_sub(u64::try_from(bytes).unwrap_or(u64::MAX));
    }

    fn next_byte(&mut self) -> Result<Option<u8>, InputError> {
        let byte = self.held_after_a_pull(1)?.first().copied();
        if byte.is_some() {
            self.pass(1);
        }
        Ok(byte)
    }

    #[inline]
    fn pull_when_nothing_is_held(&mut self) -> Result<(), InputError> {
        if self.left == 0 {
            return Ok(());
        }
        while self.taken >= self.held.len() {
            self.held.clear();
            self.taken = 0;
            let pulled = match &mut self.bytes {
                SubStreamSource::Decoded(coder) if coder.ending() == Ending::Failed => {
                    return Ok(());
                }
                SubStreamSource::Decoded(coder) => {
                    let pulled = coder.pull(&mut self.held)?;
                    if let Some(failed_at) = coder.failed_at() {
                        let real = usize::try_from(failed_at.saturating_sub(self.pulled))
                            .unwrap_or(usize::MAX);
                        self.held.truncate(real);
                    }
                    self.pulled = self.pulled.saturating_add(self.held.as_slice().length());
                    pulled
                }
                SubStreamSource::Packed(packed) => packed.pull(&mut self.held)?,
            };
            if !pulled {
                self.outgrown = true;
                return Ok(());
            }
        }
        Ok(())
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
        let mut left = count;
        while left > 0 {
            let passed = self.held_after_a_pull(left)?.len();
            if passed == 0 {
                break;
            }
            self.pass(passed);
            left = left.saturating_sub(u64::try_from(passed).unwrap_or(u64::MAX));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::arithmetic_side_effects,
        clippy::indexing_slicing
    )]

    use std::io::Write as _;

    use debar_matching::WorkMeter;
    use lzma_rust2::filter::bcj2::{Bcj2Options, Bcj2Writer};

    use super::{FourStreamBytes, FourStreamSource, SubStream};
    use crate::decoder_history::DecoderMemory;
    use crate::object::Object;
    use crate::pulled::{Pull, Reading};
    use crate::seven_zip::folder::MainCoder;
    use crate::seven_zip::folder_bytes::{Ending, PackedStream};

    const LARGEST_HISTORY: u64 = 64 << 20;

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
        };
        let archive = [main, range_coded, call_targets, jump_targets].concat();
        let object = Object::held(archive, WorkMeter::unlimited());
        let mut bytes = FourStreamBytes::new(
            object,
            source,
            Reading::First,
            DecoderMemory::of_its_own(LARGEST_HISTORY),
        );
        let mut decoded = Vec::new();
        while bytes.pull(&mut decoded).unwrap() {}

        assert_eq!(bytes.ending(), Ending::Failed);
        assert_eq!(decoded, vec![0; contents.len()]);
    }

    fn read_with_bytes_added_to_a_stream(contents: &[u8], added_to: usize) -> (Vec<u64>, bool) {
        let options = Bcj2Options {
            uncompressed_size: None,
            relative_limit: Bcj2Options::RELATIVE_LIMIT_MAX,
        };
        let mut writer = Bcj2Writer::new(std::array::from_fn(|_| Vec::new()), &options).unwrap();
        writer.write_all(contents).unwrap();
        let mut streams = writer.finish().unwrap();
        if let Some(stream) = streams.get_mut(added_to) {
            stream.extend([0x5a; 8]);
        }
        let [main, call_targets, jump_targets, range_coded] = &streams;
        let calls_at = main.len();
        let jumps_at = calls_at + call_targets.len();
        let range_at = jumps_at + jump_targets.len();
        let source = FourStreamSource {
            jumps: stored(jumps_at, jump_targets),
            calls: stored(calls_at, call_targets),
            main: stored(0, main),
            range: PackedStream {
                offset: u64::try_from(range_at).unwrap(),
                length: u64::try_from(range_coded.len()).unwrap(),
            },
            length: u64::try_from(contents.len()).unwrap(),
        };
        let mut bytes = FourStreamBytes::new(
            Object::held(streams.concat(), WorkMeter::unlimited()),
            source,
            Reading::First,
            DecoderMemory::of_its_own(LARGEST_HISTORY),
        );
        let mut decoded = Vec::new();
        while bytes.pull(&mut decoded).unwrap() {}
        assert_eq!(bytes.ending(), Ending::Whole);
        assert_eq!(decoded.len(), contents.len());
        let windows = bytes.packed_read();
        let left_in_the_archive = [0, calls_at, jumps_at, range_at]
            .into_iter()
            .zip(&streams)
            .map(|(offset, stream)| {
                let window = windows
                    .iter()
                    .find(|window| usize::try_from(window.offset).unwrap() == offset)
                    .unwrap();
                u64::try_from(stream.len()).unwrap() - window.length
            })
            .collect();
        (left_in_the_archive, bytes.used_its_streams_up())
    }

    #[test]
    fn what_a_bcj2_folder_leaves_of_any_of_its_streams_is_told() {
        const NO_STREAM: usize = 4;
        const RANGE_CODED: usize = 3;
        let calls_and_jumps = [0xe8, 0x10, 0, 0, 0, 0xe9, 0x20, 0, 0, 0, 0x41];
        for repeated in [64, 20_000] {
            let contents = calls_and_jumps.repeat(repeated);
            let (left, used_up) = read_with_bytes_added_to_a_stream(&contents, NO_STREAM);
            assert!(used_up);
            assert_eq!(left[..RANGE_CODED], [0, 0, 0]);
            assert!(left[RANGE_CODED] <= 1, "{left:?}");
            for added_to in 0..RANGE_CODED {
                let (_, used_up) = read_with_bytes_added_to_a_stream(&contents, added_to);
                assert!(!used_up, "{added_to}");
            }
            let (left, _) = read_with_bytes_added_to_a_stream(&contents, RANGE_CODED);
            assert!(left[RANGE_CODED] >= 8, "{left:?}");
        }
    }

    #[test]
    fn a_bcj2_folder_that_converts_more_calls_than_its_length_leaves_room_for_reads_its_targets_back()
     {
        const CONVERTED_BY_THE_FIRST_BIT: [u8; 5] = [0, 0xff, 0xff, 0xff, 0xf0];
        const TARGET_IN_THE_STREAM: [u8; 4] = [0x11, 0x22, 0x33, 0x49];
        const TARGET_AFTER_THE_CALL: [u8; 4] = [0x44, 0x33, 0x22, 0x11];
        const LENGTH: usize = 200_001;
        let mut main = vec![0x90; LENGTH];
        main[0] = 0xe8;
        let calls_at = LENGTH;
        let range_at = calls_at + TARGET_IN_THE_STREAM.len();
        let source = FourStreamSource {
            jumps: stored(range_at, &[]),
            calls: stored(calls_at, &TARGET_IN_THE_STREAM),
            main: stored(0, &main),
            range: PackedStream {
                offset: u64::try_from(range_at).unwrap(),
                length: u64::try_from(CONVERTED_BY_THE_FIRST_BIT.len()).unwrap(),
            },
            length: u64::try_from(LENGTH).unwrap(),
        };
        let archive = [
            main.as_slice(),
            &TARGET_IN_THE_STREAM,
            &CONVERTED_BY_THE_FIRST_BIT,
        ]
        .concat();
        let mut bytes = FourStreamBytes::new(
            Object::held(archive, WorkMeter::unlimited()),
            source,
            Reading::First,
            DecoderMemory::of_its_own(LARGEST_HISTORY),
        );
        let mut decoded = Vec::new();
        while bytes.pull(&mut decoded).unwrap() {}

        assert_eq!(bytes.ending(), Ending::Whole);
        assert_eq!(decoded[0], 0xe8);
        assert!(decoded[1..] == TARGET_AFTER_THE_CALL.repeat(LENGTH / 4));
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
        };
        let archive = [main, range_coded, call_targets, jump_targets].concat();
        let object = Object::held(archive, WorkMeter::unlimited());
        let mut bytes =
            FourStreamBytes::new(object, source, Reading::First, DecoderMemory::of_its_own(0));
        let mut decoded = Vec::new();
        while bytes.pull(&mut decoded).unwrap() {}

        assert_eq!(bytes.ending(), Ending::Whole);
        assert_eq!(decoded, contents);
    }

    #[test]
    fn a_large_bcj2_folder_whose_conversion_fails_in_its_first_piece_holds_the_layout_of_a_failed_conversion()
     {
        const RANGE_CODER_START_BYTES: usize = 5;
        let mut contents = [0xe8, 0x10, 0, 0, 0].repeat(256);
        contents.extend((0..256 * 1024u32).map(|at| b'a' + u8::try_from(at % 23).unwrap()));
        let options = Bcj2Options {
            uncompressed_size: None,
            relative_limit: Bcj2Options::RELATIVE_LIMIT_MAX,
        };
        let mut writer = Bcj2Writer::new(std::array::from_fn(|_| Vec::new()), &options).unwrap();
        writer.write_all(&contents).unwrap();
        let [main, call_targets, jump_targets, mut range_coded] = writer.finish().unwrap();
        range_coded.truncate(RANGE_CODER_START_BYTES);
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
        };
        let archive = [main.clone(), range_coded, call_targets, jump_targets].concat();
        let object = Object::held(archive, WorkMeter::unlimited());
        let mut bytes = FourStreamBytes::new(
            object,
            source,
            Reading::First,
            DecoderMemory::of_its_own(LARGEST_HISTORY),
        );
        let mut decoded = Vec::new();
        while bytes.pull(&mut decoded).unwrap() {}

        let failed_at = decoded
            .iter()
            .zip(&contents)
            .position(|(decoded, written)| decoded != written)
            .unwrap();
        let tail_start = contents.len() - main.len();
        let mut expected = contents[..failed_at].to_vec();
        expected.extend((failed_at..contents.len()).map(|at| {
            at.checked_sub(tail_start)
                .map_or(0, |in_the_main| main[in_the_main])
        }));
        assert!(failed_at < 64 * 1024);
        assert_eq!(bytes.ending(), Ending::Failed);
        assert_eq!(decoded, expected);
    }

    #[test]
    fn a_bcj2_folder_whose_first_piece_holds_all_it_produces_decodes_no_stream_after_it() {
        const RANGE_CODER_START_BYTES: usize = 5;
        const JUMPS_DECLARED_BEYOND_THEIR_TARGETS: usize = 8 << 20;
        let contents = [0xe8, 0x10, 0, 0, 0].repeat(256);
        let options = Bcj2Options {
            uncompressed_size: None,
            relative_limit: Bcj2Options::RELATIVE_LIMIT_MAX,
        };
        let mut writer = Bcj2Writer::new(std::array::from_fn(|_| Vec::new()), &options).unwrap();
        writer.write_all(&contents).unwrap();
        let [main, call_targets, jump_targets, mut range_coded] = writer.finish().unwrap();
        range_coded.truncate(RANGE_CODER_START_BYTES);
        let spent_with_jumps_of = |padding: usize| {
            let mut jumps = jump_targets.clone();
            jumps.resize(jumps.len() + padding, 0);
            let range_at = main.len();
            let calls_at = range_at + range_coded.len();
            let jumps_at = calls_at + call_targets.len();
            let source = FourStreamSource {
                jumps: stored(jumps_at, &jumps),
                calls: stored(calls_at, &call_targets),
                main: stored(0, &main),
                range: PackedStream {
                    offset: u64::try_from(range_at).unwrap(),
                    length: u64::try_from(range_coded.len()).unwrap(),
                },
                length: u64::try_from(contents.len()).unwrap(),
            };
            let archive = [
                main.clone(),
                range_coded.clone(),
                call_targets.clone(),
                jumps,
            ]
            .concat();
            let work = WorkMeter::unlimited();
            let object = Object::held(archive, work.clone());
            let mut bytes = FourStreamBytes::new(
                object,
                source,
                Reading::First,
                DecoderMemory::of_its_own(LARGEST_HISTORY),
            );
            let mut decoded = Vec::new();
            while bytes.pull(&mut decoded).unwrap() {}
            assert_eq!(bytes.ending(), Ending::Failed);
            assert_eq!(decoded.len(), contents.len());
            work.spent()
        };

        let settled_at_once = spent_with_jumps_of(0);
        let handed_on_whole = spent_with_jumps_of(JUMPS_DECLARED_BEYOND_THEIR_TARGETS);

        assert!(
            handed_on_whole <= settled_at_once * 2,
            "{handed_on_whole} units against {settled_at_once} for the same output"
        );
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
            };
            let archive = [
                main.clone(),
                range_coded.clone(),
                call_targets.clone(),
                jump_targets.clone(),
            ]
            .concat();
            let object = Object::held(archive, WorkMeter::unlimited());
            let mut bytes = FourStreamBytes::new(
                object,
                source,
                Reading::First,
                DecoderMemory::of_its_own(largest_history),
            );
            let mut decoded = Vec::new();
            while bytes.pull(&mut decoded).unwrap() {}
            (bytes.ending(), decoded.len())
        };

        assert_eq!(decoded_with(0), (Ending::HistoryOutgrown, 1));
        assert_eq!(decoded_with(1), (Ending::HistoryOutgrown, 2));
    }
}
