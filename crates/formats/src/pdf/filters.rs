mod ascii85;
mod ascii_hex;
mod first_attempt;
pub mod flate;
mod lzw;
mod pending_input;
mod predictor;
mod run_length;

use std::cell::Cell;
use std::rc::Rc;

use debar_matching::{ByteWork, SetupWork, WorkMeter};
use debar_platform::input::InputError;

use crate::decoder_history::{DecoderMemory, HistoryCharged};
use crate::pdf::document_flags::DocumentFlags;
use crate::pdf::filters::flate::KeptInflater;
use crate::pdf::filters::pending_input::PendingInput;
pub use crate::pdf::filters::predictor::Prediction;
use crate::pdf::objects::Filter;
use crate::pdf::tokens::{
    END_OF_A_STREAM, FEWEST_LETTERS_OF_A_KEYWORD_CUT_SHORT, is_c_space, is_structure_space,
};
use crate::pulled::{Pull, Reading};

pub const DECODED_IN_STEPS_OF: u64 = 256 * 1024;
pub const MOST_OUTPUT_PER_STEP: usize = 64 * 1024;
const STEPS_HELD_PER_STAGE: usize = 4;
pub const INFLATER_HELD_BYTES: usize = 48 * 1024;
const HELD_BY_EACH_STAGE: usize = STEPS_HELD_PER_STAGE * MOST_OUTPUT_PER_STEP + INFLATER_HELD_BYTES;

pub const fn held_by_a_chain_of(filters: usize) -> usize {
    filters.saturating_mul(HELD_BY_EACH_STAGE)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decoding {
    AsTheReferenceDoes(Filter),
    AsTheFormatDefines(Filter),
    Prediction(Prediction),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StageOutcome {
    Decoded,
    Failed,
    Untouched,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndOfTheData {
    Marked,
    WhereTheInputEnds,
    WithoutTheMarkItNeeds,
    BeforeDataLeftUndecoded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PastTheMark {
    ends: EndOfTheData,
    outcome: StageOutcome,
    is_finished: bool,
    first_word: KeywordCutShort,
}

impl PastTheMark {
    pub const fn of_data_that_was(outcome: StageOutcome) -> Self {
        Self {
            ends: EndOfTheData::Marked,
            outcome,
            is_finished: false,
            first_word: KeywordCutShort::NotBegun,
        }
    }

    pub fn reads(&mut self, rest: &[u8], last: bool) {
        for byte in rest.iter().copied() {
            self.first_word = self.first_word.followed_by(byte);
            if self.first_word == KeywordCutShort::AnotherWord {
                break;
            }
        }
        let holds_no_data = self.first_word.holds_no_data(last);
        if !holds_no_data {
            self.ends = EndOfTheData::BeforeDataLeftUndecoded;
        }
        self.is_finished |= last || !holds_no_data;
    }

    pub fn finished(self) -> Option<StageOutcome> {
        self.is_finished.then_some(self.outcome)
    }

    pub const fn ends(self) -> EndOfTheData {
        self.ends
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeywordCutShort {
    NotBegun,
    Letters(usize),
    Ended,
    AnotherWord,
}

impl KeywordCutShort {
    fn followed_by(self, byte: u8) -> Self {
        let is_white_space = is_structure_space(byte);
        let letters = match self {
            Self::NotBegun | Self::Ended if is_white_space => return self,
            Self::NotBegun => 0,
            Self::Letters(letters)
                if is_white_space && letters >= FEWEST_LETTERS_OF_A_KEYWORD_CUT_SHORT =>
            {
                return Self::Ended;
            }
            Self::Letters(letters) => letters,
            Self::Ended | Self::AnotherWord => return Self::AnotherWord,
        };
        let next = letters.saturating_add(1);
        if next < END_OF_A_STREAM.len() && END_OF_A_STREAM.get(letters) == Some(&byte) {
            Self::Letters(next)
        } else {
            Self::AnotherWord
        }
    }

    const fn holds_no_data(self, last: bool) -> bool {
        match self {
            Self::NotBegun | Self::Ended => true,
            Self::Letters(letters) => !last || letters >= FEWEST_LETTERS_OF_A_KEYWORD_CUT_SHORT,
            Self::AnotherWord => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StageReport {
    pub outcome: StageOutcome,
    pub produced: u64,
    pub needed_beyond_the_limit: Option<u64>,
    pub cut_short_by_damage: bool,
    pub ends: EndOfTheData,
    pub decoded_from: u64,
    pub damage_met: DocumentFlags,
}

impl StageReport {
    const UNFINISHED: Self = Self {
        outcome: StageOutcome::Failed,
        produced: 0,
        needed_beyond_the_limit: None,
        cut_short_by_damage: false,
        ends: EndOfTheData::WhereTheInputEnds,
        decoded_from: 0,
        damage_met: DocumentFlags::NONE,
    };
}

pub trait Decoder {
    fn decode(
        &mut self,
        input: &[u8],
        last: bool,
        output: &mut Vec<u8>,
    ) -> Result<usize, InputError>;

    fn finished(&self) -> Option<StageOutcome>;

    fn needed_beyond_the_limit(&self) -> Option<u64> {
        None
    }

    fn cut_short_by_damage(&self) -> bool {
        false
    }

    fn ends(&self) -> EndOfTheData;

    fn decoded_from(&self) -> u64 {
        0
    }

    fn damage_met(&self) -> DocumentFlags {
        DocumentFlags::default()
    }

    fn read_again_from(&mut self) -> Option<u64> {
        None
    }

    fn begin_again_at(&mut self, _offset: u64) {}

    fn may_read_again(&self) -> bool {
        false
    }
}

pub struct Capacity {
    reserved: u64,
    limit: Option<u64>,
    needed_beyond_the_limit: Option<u64>,
}

impl Capacity {
    pub const fn new(limit: Option<u64>) -> Self {
        Self {
            reserved: DECODED_IN_STEPS_OF,
            limit,
            needed_beyond_the_limit: None,
        }
    }

    pub fn holds(&mut self, needed: u64) -> bool {
        while needed > self.reserved {
            let grown = self.reserved.saturating_add(DECODED_IN_STEPS_OF);
            if self.limit.is_some_and(|limit| grown > limit) {
                self.needed_beyond_the_limit = Some(grown);
                return false;
            }
            self.reserved = grown;
        }
        true
    }

    pub const fn needed_beyond_the_limit(&self) -> Option<u64> {
        self.needed_beyond_the_limit
    }
}

pub const fn step_full(output: &[u8]) -> bool {
    output.len() >= MOST_OUTPUT_PER_STEP
}

pub type SourceFactory<'a> = Rc<dyn Fn(Reading) -> Box<dyn Pull + 'a> + 'a>;

struct Chain<'a> {
    source: SourceFactory<'a>,
    places: Vec<PlaceInTheChain>,
    limit: Option<u64>,
    work: WorkMeter,
    retry_memory: Option<DecoderMemory>,
    kept_inflater: KeptInflater,
}

pub struct Resume<'r> {
    pub retry_points: &'r [Option<u64>],
    pub retry_memory: Option<DecoderMemory>,
    pub kept_inflater: &'r KeptInflater,
}

struct RetryInput {
    from: u64,
    bytes: Vec<u8>,
    charged: HistoryCharged,
}

struct PlaceInTheChain {
    decoding: Decoding,
    report: Cell<StageReport>,
    begins_again_at: Cell<Option<u64>>,
    damage_met_before: Cell<DocumentFlags>,
}

impl<'a> Chain<'a> {
    fn room_made_for(&self, retry: &mut RetryInput, more: usize) -> bool {
        let Some(memory) = self.retry_memory.as_ref() else {
            return false;
        };
        let needed = retry.bytes.len().saturating_add(more);
        let capacity = retry.bytes.capacity();
        if needed <= capacity {
            return true;
        }
        let room = usize::try_from(memory.room_left()).unwrap_or(usize::MAX);
        let grown = capacity
            .saturating_mul(2)
            .max(needed)
            .min(capacity.saturating_add(room));
        if grown < needed {
            return false;
        }
        let charged = u64::try_from(grown.saturating_sub(capacity)).unwrap_or(u64::MAX);
        if memory.charged_more(&mut retry.charged, charged).is_err() {
            return false;
        }
        retry
            .bytes
            .reserve_exact(grown.saturating_sub(retry.bytes.len()));
        true
    }

    fn stages(self: &Rc<Self>, through: usize, reading: Reading) -> Box<dyn Pull + 'a> {
        let mut output = (self.source)(reading);
        for (position, place) in self.places.iter().enumerate().take(through) {
            let mut decoder = decoder(place.decoding, self.limit, &self.work, &self.kept_inflater);
            let begins_again_at = place.begins_again_at.get();
            if let Some(offset) = begins_again_at {
                decoder.begin_again_at(offset);
            }
            let begins_at = begins_again_at.unwrap_or(0);
            let retry_input = self
                .retry_memory
                .as_ref()
                .filter(|_| decoder.may_read_again())
                .map(|memory| RetryInput {
                    from: begins_at,
                    bytes: Vec::new(),
                    charged: memory.nothing_charged(),
                });
            output = Box::new(FilterStage {
                chain: Rc::clone(self),
                position,
                upstream: output,
                left_to_skip: begins_at,
                input_at: begins_at,
                decoder,
                pending: PendingInput::new(),
                upstream_finished: false,
                produced: 0,
                is_paid_for: false,
                retry_input,
                replayed: false,
            });
        }
        output
    }
}

struct FilterStage<'a> {
    chain: Rc<Chain<'a>>,
    position: usize,
    upstream: Box<dyn Pull + 'a>,
    left_to_skip: u64,
    input_at: u64,
    decoder: Box<dyn Decoder>,
    pending: PendingInput,
    upstream_finished: bool,
    produced: u64,
    is_paid_for: bool,
    retry_input: Option<RetryInput>,
    replayed: bool,
}

impl FilterStage<'_> {
    fn refill(&mut self) -> Result<(), InputError> {
        while !self.upstream_finished {
            let written_into = self.pending.written_into();
            let held = written_into.len();
            if !self.upstream.pull(written_into)? {
                self.upstream_finished = true;
            }
            let written_into = self.pending.written_into();
            let skipped = skippable(self.left_to_skip, written_into.len().saturating_sub(held));
            written_into.drain(held..held.saturating_add(skipped));
            self.left_to_skip = self
                .left_to_skip
                .saturating_sub(u64::try_from(skipped).unwrap_or(u64::MAX));
            if self.left_to_skip == 0 {
                break;
            }
        }
        if self.left_to_skip > 0 {
            let received = self.input_at.saturating_sub(self.left_to_skip);
            return Err(InputError::BeyondTheEnd {
                offset: received,
                wanted: self.left_to_skip,
                length: received,
            });
        }
        Ok(())
    }

    fn read_again_from(&mut self, offset: u64) {
        if let Some(place) = self.chain.places.get(self.position) {
            place.begins_again_at.set(Some(offset));
            place.damage_met_before.set(self.decoder.damage_met());
        }
        if offset >= self.input_at {
            self.let_go_of_the_retry_input();
            return;
        }
        if self.replayed_from_the_retry_input(offset) {
            return;
        }
        self.upstream = self.chain.stages(self.position, Reading::Again);
        self.upstream_finished = false;
        self.left_to_skip = offset;
        self.input_at = offset;
        self.replayed = false;
        self.pending = PendingInput::new();
    }

    fn kept_for_a_retry(&mut self, consumed: usize) {
        let Some(retry) = self.retry_input.as_mut() else {
            return;
        };
        let read = self.pending.unread().get(..consumed).unwrap_or_default();
        if !self.chain.room_made_for(retry, read.len()) {
            self.let_go_of_the_retry_input();
            return;
        }
        retry.bytes.extend_from_slice(read);
    }

    fn let_go_of_the_retry_input(&mut self) {
        self.retry_input = None;
    }

    fn replayed_from_the_retry_input(&mut self, offset: u64) -> bool {
        let Some(mut retry) = self.retry_input.take() else {
            return false;
        };
        let skipped = offset
            .checked_sub(retry.from)
            .and_then(|skipped| usize::try_from(skipped).ok())
            .filter(|skipped| *skipped <= retry.bytes.len());
        let Some(skipped) = skipped else {
            return false;
        };
        if !self.chain.room_made_for(&mut retry, self.pending.len()) {
            return false;
        }
        retry.bytes.extend_from_slice(self.pending.unread());
        self.pending = PendingInput::resuming_within(retry.bytes, skipped);
        self.input_at = offset;
        self.replayed = true;
        true
    }

    fn release_what_was_replayed_once_read(&mut self) {
        if self.pending.is_empty() && self.replayed {
            self.replayed = false;
            self.pending = PendingInput::new();
        }
    }

    fn charge(&self, consumed: usize, appended: usize) -> Result<(), InputError> {
        let bytes = |count: usize| u64::try_from(count).unwrap_or(u64::MAX);
        let work = &self.chain.work;
        work.charge_bytes_within_the_budget(ByteWork::Decoded, bytes(appended.max(consumed)))?;
        if self.position.saturating_add(1) < self.chain.places.len() {
            work.charge_bytes_within_the_budget(
                ByteWork::PassedBetweenPdfFilters,
                bytes(appended),
            )?;
        }
        Ok(())
    }

    fn finish(&mut self, outcome: StageOutcome) -> Result<(), InputError> {
        self.let_go_of_the_retry_input();
        self.replayed = false;
        self.pending = PendingInput::new();
        let mut damage_met = self.decoder.damage_met();
        if let Some(place) = self.chain.places.get(self.position) {
            damage_met.set_every_one_of(place.damage_met_before.get());
        }
        let report = StageReport {
            outcome,
            produced: self.produced,
            needed_beyond_the_limit: self.decoder.needed_beyond_the_limit(),
            cut_short_by_damage: self.decoder.cut_short_by_damage(),
            ends: self.decoder.ends(),
            decoded_from: self.decoder.decoded_from(),
            damage_met,
        };
        if let Some(place) = self.chain.places.get(self.position) {
            place.report.set(report);
        }
        self.pending.clear();
        while !self.upstream_finished {
            self.pending.clear();
            self.refill()?;
        }
        self.pending.clear();
        Ok(())
    }
}

fn skippable(left: u64, available: usize) -> usize {
    usize::try_from(left).unwrap_or(usize::MAX).min(available)
}

impl Pull for FilterStage<'_> {
    fn pull(&mut self, into: &mut Vec<u8>) -> Result<bool, InputError> {
        if !self.is_paid_for {
            self.is_paid_for = true;
            self.chain
                .work
                .charge_setup_within_the_budget(SetupWork::PdfFilterStarted)?;
        }
        let mut decoded_in_this_step = Vec::with_capacity(MOST_OUTPUT_PER_STEP);
        loop {
            if let Some(outcome) = self.decoder.finished() {
                self.finish(outcome)?;
                return Ok(false);
            }
            if self.pending.is_empty() {
                self.refill()?;
            }
            decoded_in_this_step.clear();
            let consumed = self
                .decoder
                .decode(
                    self.pending.unread(),
                    self.upstream_finished,
                    &mut decoded_in_this_step,
                )?
                .min(self.pending.len());
            self.kept_for_a_retry(consumed);
            self.pending.consume(consumed);
            self.release_what_was_replayed_once_read();
            self.input_at = self
                .input_at
                .saturating_add(u64::try_from(consumed).unwrap_or(u64::MAX));
            if let Some(offset) = self.decoder.read_again_from() {
                self.read_again_from(offset);
            }
            let appended = decoded_in_this_step.len();
            self.charge(consumed, appended)?;
            into.extend_from_slice(&decoded_in_this_step);
            if appended > 0 || !self.decoder.may_read_again() {
                self.let_go_of_the_retry_input();
            }
            if appended > 0 {
                self.produced = self
                    .produced
                    .saturating_add(u64::try_from(appended).unwrap_or(u64::MAX));
                return Ok(true);
            }
            if consumed == 0 && self.decoder.finished().is_none() {
                if self.upstream_finished {
                    self.finish(StageOutcome::Failed)?;
                    return Ok(false);
                }
                self.refill()?;
            }
        }
    }
}

pub struct Pipeline<'a> {
    pub output: Box<dyn Pull + 'a>,
    chain: Rc<Chain<'a>>,
}

impl Pipeline<'_> {
    pub fn retry_points(&self) -> Vec<Option<u64>> {
        let places = self.chain.places.iter();
        places.map(|place| place.begins_again_at.get()).collect()
    }

    pub fn reports(&self) -> Vec<StageReport> {
        let places = self.chain.places.iter();
        places.map(|place| place.report.get()).collect()
    }
}

pub fn as_the_reference_does(filters: &[Filter]) -> Vec<Decoding> {
    filters
        .iter()
        .copied()
        .map(Decoding::AsTheReferenceDoes)
        .collect()
}

pub fn pipeline<'a>(
    source: SourceFactory<'a>,
    decodings: &[Decoding],
    limit: Option<u64>,
    reading: Reading,
    work: &WorkMeter,
    resume: Resume<'_>,
) -> Pipeline<'a> {
    let chain = Rc::new(Chain {
        source,
        places: decodings
            .iter()
            .zip(
                resume
                    .retry_points
                    .iter()
                    .copied()
                    .chain(std::iter::repeat(None)),
            )
            .map(|(decoding, retry_point)| PlaceInTheChain {
                decoding: *decoding,
                report: Cell::new(StageReport::UNFINISHED),
                begins_again_at: Cell::new(retry_point),
                damage_met_before: Cell::new(DocumentFlags::NONE),
            })
            .collect(),
        limit,
        work: work.clone(),
        retry_memory: resume.retry_memory,
        kept_inflater: resume.kept_inflater.clone(),
    });
    let output = chain.stages(decodings.len(), reading);
    Pipeline { output, chain }
}

fn decoder(
    decoding: Decoding,
    limit: Option<u64>,
    work: &WorkMeter,
    kept_inflater: &KeptInflater,
) -> Box<dyn Decoder> {
    let filter = match decoding {
        Decoding::AsTheFormatDefines(Filter::AsciiHex) => {
            return Box::new(ascii_hex::AsciiHexOfTheFormat::new());
        }
        Decoding::AsTheFormatDefines(Filter::Ascii85) => {
            return Box::new(
                ascii85::Ascii85::passing_over(is_structure_space).ending_with_its_input(),
            );
        }
        Decoding::AsTheFormatDefines(Filter::Flate) => {
            return Box::new(flate::flate(limit, work, kept_inflater).taking_empty_data());
        }
        Decoding::AsTheFormatDefines(Filter::Lzw) => {
            return Box::new(lzw::lzw_of_the_format(limit, work));
        }
        Decoding::Prediction(prediction) => {
            return Box::new(predictor::Predictor::undoing(prediction, work));
        }
        Decoding::AsTheReferenceDoes(filter) | Decoding::AsTheFormatDefines(filter) => filter,
    };
    match filter {
        Filter::AsciiHex => Box::new(ascii_hex::AsciiHex::new()),
        Filter::Ascii85 => Box::new(ascii85::Ascii85::passing_over(is_c_space)),
        Filter::Flate => Box::new(flate::flate(limit, work, kept_inflater)),
        Filter::Lzw => Box::new(lzw::lzw(limit, work)),
        Filter::RunLength => Box::new(run_length::RunLength::new(limit, work)),
        Filter::LzwLeftEncoded | Filter::Fax | Filter::Dct | Filter::Jpx => {
            Box::new(Settled(StageOutcome::Untouched))
        }
        Filter::Crypt => Box::new(Settled(StageOutcome::Failed)),
    }
}

struct Settled(StageOutcome);

impl Decoder for Settled {
    fn decode(
        &mut self,
        input: &[u8],
        _last: bool,
        _output: &mut Vec<u8>,
    ) -> Result<usize, InputError> {
        Ok(input.len())
    }

    fn finished(&self) -> Option<StageOutcome> {
        Some(self.0)
    }

    fn ends(&self) -> EndOfTheData {
        EndOfTheData::WhereTheInputEnds
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

    use std::io::Write as _;

    use flate2::Compression;
    use flate2::write::ZlibEncoder;

    use debar_matching::{DecodingWork, SetupWork, WorkMeter};
    use debar_platform::input::InputError;
    use miniz_oxide::inflate::TINFLStatus;
    use miniz_oxide::inflate::core::{DecompressorOxide, decompress, inflate_flags};

    use std::cell::Cell;
    use std::rc::Rc;

    use super::{
        Decoding, EndOfTheData, KeptInflater, Pipeline, Resume, SourceFactory, StageOutcome,
        StageReport,
    };
    use crate::decoder_history::DecoderMemory;
    use crate::pdf::document_flags::DocumentFlags;
    use crate::pdf::filter_chain::verdict;

    const MOST_RETRY_INPUT_HELD: usize = 64 * 1024;

    fn holding_retry_input<'r>(
        retry_points: &'r [Option<u64>],
        kept_inflater: &'r KeptInflater,
    ) -> Resume<'r> {
        Resume {
            retry_points,
            retry_memory: Some(DecoderMemory::of_its_own(
                u64::try_from(MOST_RETRY_INPUT_HELD).unwrap(),
            )),
            kept_inflater,
        }
    }
    use crate::object::Object;
    use crate::pdf::objects::Filter;
    use crate::pulled::{Reading, WindowSource};

    #[test]
    fn a_stage_pulled_into_bytes_already_held_decodes_the_whole_stream() {
        let decoded = vec![b'a'; 300 * 1024];
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&decoded).unwrap();
        let compressed = encoder.finish().unwrap();
        let mut stage = pipeline(
            held(compressed),
            &[Filter::Flate],
            None,
            Reading::First,
            &WorkMeter::unlimited(),
        )
        .output;
        let already_held = 100 * 1024;
        let mut into = vec![0u8; already_held];

        while stage.pull(&mut into).unwrap() {}

        assert_eq!(into.len() - already_held, decoded.len());
    }

    fn pipeline<'a>(
        source: SourceFactory<'a>,
        filters: &[Filter],
        limit: Option<u64>,
        reading: Reading,
        work: &WorkMeter,
    ) -> Pipeline<'a> {
        super::pipeline(
            source,
            &super::as_the_reference_does(filters),
            limit,
            reading,
            work,
            holding_retry_input(&[], &KeptInflater::default()),
        )
    }

    fn held(stream: Vec<u8>) -> SourceFactory<'static> {
        counted(stream, Rc::new(Cell::new(0)))
    }

    fn counted(stream: Vec<u8>, built: Rc<Cell<u64>>) -> SourceFactory<'static> {
        let length = u64::try_from(stream.len()).unwrap();
        let object = Object::held(stream, WorkMeter::unlimited());
        Rc::new(move |reading| {
            built.set(built.get() + 1);
            Box::new(WindowSource::new(object.clone(), 0, length, reading))
        })
    }

    fn zlib(contents: &[u8]) -> Vec<u8> {
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(contents).unwrap();
        encoder.finish().unwrap()
    }

    fn hex(contents: &[u8]) -> Vec<u8> {
        contents
            .iter()
            .flat_map(|byte| format!("{byte:02x}").into_bytes())
            .chain(*b">")
            .collect()
    }

    fn after_a_first_line_that_inflates_to_nothing(second_line: &[u8]) -> Vec<u8> {
        [&[0x78, 0x9c, b'\r'], second_line].concat()
    }

    fn empty_stored_blocks_then_a_line_then(second_line: &[u8]) -> Vec<u8> {
        const ZLIB_HEADER: &[u8] = &[0x78, 0x9c];
        const EMPTY_STORED_BLOCK: &[u8] = &[0x00, 0x00, 0x00, 0xff, 0xff];
        let mut stream = ZLIB_HEADER.to_vec();
        while stream.len() < 2 * 1024 * 1024 {
            stream.extend_from_slice(EMPTY_STORED_BLOCK);
        }
        stream.push(b'\r');
        stream.extend_from_slice(second_line);
        stream
    }

    fn decoded(source: SourceFactory<'static>, filters: &[Filter]) -> (Vec<u8>, Vec<StageOutcome>) {
        let mut decoding = pipeline(
            source,
            filters,
            None,
            Reading::First,
            &WorkMeter::unlimited(),
        );
        let mut into = Vec::new();
        while decoding.output.pull(&mut into).unwrap() {}
        let reports = decoding.reports();
        let outcomes = reports.iter().map(|report| report.outcome).collect();
        (into, outcomes)
    }

    #[test]
    fn a_flate_stream_failing_after_megabytes_without_output_is_inflated_again_from_its_second_line()
     {
        let contents = b"the second line holds the zlib stream".repeat(100);
        let stream = empty_stored_blocks_then_a_line_then(&zlib(&contents));

        let (output, outcomes) = decoded(held(stream), &[Filter::Flate]);

        assert!(output == contents);
        assert_eq!(outcomes, [StageOutcome::Decoded]);
    }

    #[test]
    fn a_flate_stage_retried_after_another_filter_leaves_that_filter_decoded_to_its_end() {
        let contents = b"the second line holds the zlib stream".repeat(100);
        for flate_input in [
            after_a_first_line_that_inflates_to_nothing(&zlib(&contents)),
            empty_stored_blocks_then_a_line_then(&zlib(&contents)),
        ] {
            let (output, outcomes) =
                decoded(held(hex(&flate_input)), &[Filter::AsciiHex, Filter::Flate]);

            assert!(output == contents);
            assert_eq!(outcomes, [StageOutcome::Decoded, StageOutcome::Decoded]);
        }
    }

    #[test]
    fn the_reports_a_verdict_is_built_from_count_each_stage_once_however_many_stages_are_rebuilt_to_read_again()
     {
        const RETRIED_FLATE_FILTERS: usize = 4;
        let mut layers = vec![b"payload at the bottom".repeat(50)];
        for _ in 0..RETRIED_FLATE_FILTERS {
            let inner = layers.last().unwrap();
            layers.push(stored_blocks_of(2 * MOST_RETRY_INPUT_HELD, &zlib(inner)));
        }
        let stream = hex(layers.last().unwrap());
        let mut filters = vec![Filter::AsciiHex];
        filters.extend([Filter::Flate; RETRIED_FLATE_FILTERS]);
        let built = Rc::new(Cell::new(0));
        let mut decoding = pipeline(
            counted(stream, Rc::clone(&built)),
            &filters,
            None,
            Reading::First,
            &WorkMeter::unlimited(),
        );
        let mut output = Vec::new();

        while decoding.output.pull(&mut output).unwrap() {}

        assert!(output == layers[0]);
        assert!(built.get() > 1, "no stage was rebuilt to read again");
        let reports: Vec<StageReport> = decoding.reports();
        let second_line_of = |layer: usize| {
            let read = layers.get(layer + 1);
            read.map_or(0, |read| read.len() - zlib(&layers[layer]).len())
        };
        let produced_once: Vec<StageReport> = (0..layers.len())
            .rev()
            .map(|layer| StageReport {
                outcome: StageOutcome::Decoded,
                produced: u64::try_from(layers[layer].len()).unwrap(),
                needed_beyond_the_limit: None,
                cut_short_by_damage: false,
                ends: EndOfTheData::Marked,
                decoded_from: u64::try_from(second_line_of(layer)).unwrap(),
                damage_met: if second_line_of(layer) > 0 {
                    DocumentFlags::from(0x40)
                } else {
                    DocumentFlags::NONE
                },
            })
            .collect();
        assert_eq!(reports, produced_once);
    }

    const RESERVED_BLOCK: &[u8] = &[0b111];
    const LAST_EMPTY_BLOCK: &[u8] = &[1, 0, 0, 0xff, 0xff];
    const CHECKSUM_BYTES: usize = 4;

    fn zlib_of_a_stored_block(contents: &[u8], then: &[u8]) -> Vec<u8> {
        let length = u16::try_from(contents.len()).unwrap();
        [
            &[0x78, 0x01, 0],
            &length.to_le_bytes()[..],
            &(!length).to_le_bytes(),
            contents,
            then,
        ]
        .concat()
    }

    fn cut_short_by_damage(stream: &[u8], filters: &[Filter]) -> Vec<bool> {
        let mut decoding = pipeline(
            held(stream.to_vec()),
            filters,
            None,
            Reading::First,
            &WorkMeter::unlimited(),
        );
        decoded_to_the_end(&mut decoding);
        reports_of(&decoding)
            .iter()
            .map(|report| report.cut_short_by_damage)
            .collect()
    }

    #[test]
    fn a_flate_stream_not_decoded_whole_says_so_whether_or_not_it_made_anything() {
        let whole = zlib(b"the contents of the stream");
        let mut flushing = ZlibEncoder::new(Vec::new(), Compression::default());
        flushing.write_all(b"the contents of the stream").unwrap();
        flushing.flush().unwrap();
        let flushed = flushing.get_ref().clone();
        let on_the_next_line = |first: &[u8], second: &[u8]| [first, b"\n", second].concat();
        let refused_at_once = [&[0x78, 0x01], RESERVED_BLOCK].concat();
        for (stream, cut_short, case) in [
            (whole.clone(), false, "whole"),
            (zlib(b""), false, "whole and empty"),
            (
                whole[..whole.len() - 1].to_vec(),
                false,
                "short of the last byte of its checksum",
            ),
            (
                whole[..whole.len() - CHECKSUM_BYTES].to_vec(),
                false,
                "short of its checksum",
            ),
            (
                whole[..whole.len() - CHECKSUM_BYTES - 1].to_vec(),
                true,
                "short of its last block's end",
            ),
            (whole[..1].to_vec(), true, "one byte long"),
            (flushed.clone(), false, "flushed, with no last block"),
            (
                [&flushed[..], b"\r\n"].concat(),
                false,
                "flushed, before a line end",
            ),
            (
                flushed[..flushed.len() / 2].to_vec(),
                true,
                "flushed, and cut short",
            ),
            (b"\n".to_vec(), false, "empty but for a line feed"),
            (b"\r\n".to_vec(), false, "empty but for a line end"),
            (b" \r\n\n".to_vec(), false, "empty but for white space"),
            (b" \nx".to_vec(), true, "white space and one byte"),
            (
                [b" \n", &zlib(b"")[..]].concat(),
                false,
                "whole and empty, after a blank line",
            ),
            (
                [b"x\n", &zlib(b"")[..]].concat(),
                true,
                "whole and empty, after a line that is refused",
            ),
            (
                [b"  x\n", &zlib(b"")[..]].concat(),
                true,
                "whole and empty, after a line refused at its blank start",
            ),
            (refused_at_once.clone(), true, "refused at its first block"),
            (
                zlib_of_a_stored_block(b"before", RESERVED_BLOCK),
                true,
                "refused at its second block",
            ),
            (
                on_the_next_line(&refused_at_once, &whole),
                false,
                "refused, then whole from its second line",
            ),
            (
                on_the_next_line(&refused_at_once, b"not zlib data"),
                true,
                "refused from both its lines",
            ),
            (
                on_the_next_line(&refused_at_once, b"x"),
                true,
                "refused, with a second line too short to tell",
            ),
            (
                on_the_next_line(&zlib(b""), b"not zlib data"),
                false,
                "whole and empty, before other bytes",
            ),
        ] {
            assert_eq!(
                cut_short_by_damage(&stream, &[Filter::Flate]),
                [cut_short],
                "{case}"
            );
        }
    }

    #[test]
    fn damage_met_by_any_filter_of_a_chain_is_the_chains() {
        let damaged_then_hex = zlib_of_a_stored_block(b"6162636465>", RESERVED_BLOCK);
        let hex_then_damaged = hex(&zlib_of_a_stored_block(b"abcde", RESERVED_BLOCK));
        let whole = zlib_of_a_stored_block(b"6162636465>", LAST_EMPTY_BLOCK);
        for (stream, filters, cut_short) in [
            (
                damaged_then_hex,
                [Filter::Flate, Filter::AsciiHex],
                [true, false],
            ),
            (
                hex_then_damaged,
                [Filter::AsciiHex, Filter::Flate],
                [false, true],
            ),
            (whole, [Filter::Flate, Filter::AsciiHex], [false, false]),
        ] {
            let mut decoding = pipeline(
                held(stream),
                &filters,
                None,
                Reading::First,
                &WorkMeter::unlimited(),
            );
            assert_eq!(decoded_to_the_end(&mut decoding), b"abcde");
            let reports = reports_of(&decoding);

            let of_each: Vec<bool> = reports
                .iter()
                .map(|report| report.cut_short_by_damage)
                .collect();
            assert_eq!(of_each, cut_short);
            assert_eq!(
                verdict(&reports).first_filter_damaged,
                cut_short.iter().position(|cut_short| *cut_short)
            );
        }
    }

    fn stored_blocks_of(length: usize, then_a_line_of: &[u8]) -> Vec<u8> {
        const EMPTY_STORED_BLOCK: &[u8] = &[0x00, 0x00, 0x00, 0xff, 0xff];
        let mut stream = vec![0x78, 0x9c];
        while stream.len() < length {
            stream.extend_from_slice(EMPTY_STORED_BLOCK);
        }
        stream.push(b'\r');
        stream.extend_from_slice(then_a_line_of);
        stream
    }

    fn layers_retried_after(failed_attempt_bytes: usize, filters: usize) -> Vec<Vec<u8>> {
        let mut layers = vec![b"payload at the bottom".repeat(50)];
        for _ in 0..filters {
            let inner = layers.last().unwrap();
            layers.push(stored_blocks_of(failed_attempt_bytes, &zlib(inner)));
        }
        layers
    }

    fn decoded_to_the_end(decoding: &mut Pipeline<'_>) -> Vec<u8> {
        let mut output = Vec::new();
        while decoding.output.pull(&mut output).unwrap() {}
        output
    }

    fn reports_of(decoding: &Pipeline<'_>) -> Vec<StageReport> {
        decoding.reports()
    }

    const RETRIED_FILTERS: usize = 8;
    const FAILED_ATTEMPT_BYTES: usize = MOST_RETRY_INPUT_HELD / 2;

    #[test]
    fn a_retry_whose_input_fits_what_is_held_for_it_decodes_it_again_without_building_the_source_again()
     {
        let layers = layers_retried_after(FAILED_ATTEMPT_BYTES, RETRIED_FILTERS);
        let built = Rc::new(Cell::new(0));
        let mut decoding = super::pipeline(
            counted(layers.last().unwrap().clone(), Rc::clone(&built)),
            &[Decoding::AsTheReferenceDoes(Filter::Flate); RETRIED_FILTERS],
            None,
            Reading::First,
            &WorkMeter::unlimited(),
            holding_retry_input(&[], &KeptInflater::default()),
        );

        let output = decoded_to_the_end(&mut decoding);

        assert!(output == layers[0]);
        assert_eq!(built.get(), 1);
        assert!(decoding.retry_points().iter().all(Option::is_some));
    }

    #[test]
    fn a_retry_whose_input_passes_what_is_held_for_it_builds_the_source_again_once() {
        let layers = layers_retried_after(2 * MOST_RETRY_INPUT_HELD, RETRIED_FILTERS);
        let built = Rc::new(Cell::new(0));
        let mut decoding = super::pipeline(
            counted(layers.last().unwrap().clone(), Rc::clone(&built)),
            &[Decoding::AsTheReferenceDoes(Filter::Flate); RETRIED_FILTERS],
            None,
            Reading::First,
            &WorkMeter::unlimited(),
            holding_retry_input(&[], &KeptInflater::default()),
        );

        let output = decoded_to_the_end(&mut decoding);

        assert!(output == layers[0]);
        assert_eq!(built.get(), 1 + u64::try_from(RETRIED_FILTERS).unwrap());
    }

    #[test]
    fn the_damage_a_stage_met_is_kept_when_the_stages_before_it_are_rebuilt() {
        let after_a_return = [
            b"\r".as_slice(),
            &stored_blocks_of(FAILED_ATTEMPT_BYTES, &zlib(b"payload")),
        ]
        .concat();
        let last = stored_blocks_of(FAILED_ATTEMPT_BYTES, &zlib(&after_a_return));
        let mut decoding = pipeline(
            held(last),
            &[Filter::Flate; 2],
            None,
            Reading::First,
            &WorkMeter::unlimited(),
        );

        assert!(decoded_to_the_end(&mut decoding) == b"payload");

        let damage: Vec<u32> = reports_of(&decoding)
            .into_iter()
            .map(|report| u32::from(report.damage_met))
            .collect();
        assert_eq!(damage, [1 << 6, 1 << 6 | 1 << 7]);
    }

    #[test]
    fn a_decoding_resumed_at_the_retry_points_an_earlier_one_learned_builds_its_source_once() {
        let layers = layers_retried_after(FAILED_ATTEMPT_BYTES, RETRIED_FILTERS);
        let stream = layers.last().unwrap().clone();
        let mut learning = pipeline(
            held(stream.clone()),
            &[Filter::Flate; RETRIED_FILTERS],
            None,
            Reading::First,
            &WorkMeter::unlimited(),
        );
        let learned_output = decoded_to_the_end(&mut learning);
        let retry_points = learning.retry_points();
        let built = Rc::new(Cell::new(0));

        let mut resumed = super::pipeline(
            counted(stream, Rc::clone(&built)),
            &[Decoding::AsTheReferenceDoes(Filter::Flate); RETRIED_FILTERS],
            None,
            Reading::Again,
            &WorkMeter::unlimited(),
            holding_retry_input(&retry_points, &KeptInflater::default()),
        );
        let output = decoded_to_the_end(&mut resumed);

        assert!(output == learned_output);
        assert!(output == layers[0]);
        assert_eq!(built.get(), 1);
        assert_eq!(reports_of(&resumed), reports_of(&learning));
    }

    fn work_to_decode_holding_every_retry(filters: usize) -> u64 {
        let layers = layers_retried_after(FAILED_ATTEMPT_BYTES, filters);
        let work = WorkMeter::unlimited();
        let mut decoding = super::pipeline(
            held(layers.last().unwrap().clone()),
            &vec![Decoding::AsTheReferenceDoes(Filter::Flate); filters],
            None,
            Reading::First,
            &work,
            holding_retry_input(&[], &KeptInflater::default()),
        );
        assert!(decoded_to_the_end(&mut decoding) == layers[0]);
        work.spent()
    }

    #[test]
    fn the_work_of_retried_filters_whose_input_is_held_grows_with_their_number_not_its_square() {
        let work_of_some = work_to_decode_holding_every_retry(RETRIED_FILTERS);
        let work_of_twice_as_many = work_to_decode_holding_every_retry(2 * RETRIED_FILTERS);

        assert!(
            work_of_twice_as_many * 2 <= work_of_some * 5,
            "{work_of_some} units for {RETRIED_FILTERS} retried filters, {work_of_twice_as_many} for twice as many"
        );
    }

    #[test]
    fn decoding_a_failed_attempt_again_for_a_retry_is_charged_like_any_decoding() {
        const FILTERS: usize = 12;
        const FAILED_ATTEMPT_BYTES: usize = 256 * 1024;
        const BYTES_DECODED_FOR_A_WORK_UNIT: u64 = 256;
        let mut layers = vec![b"payload at the bottom".to_vec()];
        for _ in 0..FILTERS {
            let inner = layers.last().unwrap();
            layers.push(stored_blocks_of(FAILED_ATTEMPT_BYTES, &zlib(inner)));
        }
        let stream = layers.pop().unwrap();
        let decoded_once: usize = layers.iter().map(Vec::len).sum();
        let replayed_at_least = (FILTERS - 1) * FAILED_ATTEMPT_BYTES;
        let work = WorkMeter::unlimited();

        let mut decoding = pipeline(
            held(stream),
            &[Filter::Flate; FILTERS],
            None,
            Reading::First,
            &work,
        )
        .output;
        let mut output = Vec::new();
        while decoding.pull(&mut output).unwrap() {}

        assert!(output == layers[0]);
        let charged = work.spent() * BYTES_DECODED_FOR_A_WORK_UNIT;
        assert!(
            charged
                >= u64::try_from(decoded_once + replayed_at_least).unwrap()
                    - BYTES_DECODED_FOR_A_WORK_UNIT * 64,
            "charged {charged} decoded bytes, for {decoded_once} decoded once and at least {replayed_at_least} decoded again"
        );
    }

    fn blocks_in(zlib: &[u8], decoded_length: usize) -> u64 {
        let mut decompressor = DecompressorOxide::new();
        let mut output = vec![0u8; decoded_length];
        let flags = inflate_flags::TINFL_FLAG_PARSE_ZLIB_HEADER
            | inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF
            | inflate_flags::TINFL_FLAG_STOP_ON_BLOCK_BOUNDARY;
        let (mut read, mut written, mut blocks) = (0, 0, 1);
        loop {
            let unread = zlib.get(read..).unwrap();
            let (status, taken, made) =
                decompress(&mut decompressor, unread, &mut output, written, flags);
            read += taken;
            written += made;
            if status != TINFLStatus::BlockBoundary {
                return blocks;
            }
            blocks += 1;
        }
    }

    #[test]
    fn a_first_decoding_is_charged_at_the_decoded_rate_for_what_it_reads_and_writes() {
        const BYTES_DECODED_FOR_A_WORK_UNIT: u64 = 256;
        let decoded: Vec<u8> = (0..1u32 << 20)
            .flat_map(|at| format!("{at:x} ").into_bytes())
            .collect();
        let compressed = zlib(&decoded);
        let read_and_written = u64::try_from(decoded.len() + compressed.len()).unwrap();
        let work = WorkMeter::unlimited();

        let mut decoding = pipeline(
            held(compressed.clone()),
            &[Filter::Flate],
            None,
            Reading::First,
            &work,
        )
        .output;
        let mut output = Vec::new();
        while decoding.pull(&mut output).unwrap() {}

        assert!(output == decoded);
        let blocks = WorkMeter::unlimited();
        for _ in 0..blocks_in(&compressed, decoded.len()) {
            blocks.charge_setup(SetupWork::InflatedBlock);
        }
        let least = u64::try_from(decoded.len()).unwrap() / BYTES_DECODED_FOR_A_WORK_UNIT;
        blocks.charge_decoding(DecodingWork::Inflated {
            from_bytes: u64::try_from(compressed.len()).unwrap(),
            bytes: u64::try_from(decoded.len()).unwrap(),
        });
        let most = read_and_written.div_ceil(BYTES_DECODED_FOR_A_WORK_UNIT) + blocks.spent() + 1;
        assert!(
            work.spent() >= least,
            "charged {} units for {} bytes written, under {least}",
            work.spent(),
            decoded.len()
        );
        assert!(
            work.spent() <= most,
            "charged {} units for {read_and_written} bytes read and written and its blocks, past {most}",
            work.spent()
        );
    }

    #[test]
    fn input_a_stage_reads_is_charged_though_it_decodes_to_nothing() {
        const BYTES_DECODED_FOR_A_WORK_UNIT: u64 = 256;
        let stream = empty_stored_blocks_then_a_line_then(b"");
        let read = u64::try_from(stream.len()).unwrap();
        let work = WorkMeter::unlimited();

        let mut decoding =
            pipeline(held(stream), &[Filter::Flate], None, Reading::First, &work).output;
        let mut output = Vec::new();
        while decoding.pull(&mut output).unwrap() {}

        assert_eq!(output, Vec::<u8>::new());
        let charged = work.spent() * BYTES_DECODED_FOR_A_WORK_UNIT;
        assert!(
            charged + BYTES_DECODED_FOR_A_WORK_UNIT >= read,
            "charged {charged} bytes for {read} bytes read that decoded to nothing"
        );
    }

    #[test]
    fn a_stage_whose_source_built_again_ends_before_the_offset_it_reads_again_from_is_a_read_error()
    {
        let stream = stored_blocks_of(2 * MOST_RETRY_INPUT_HELD, &zlib(b"the second line"));
        let built = Rc::new(Cell::new(0u32));
        let first_build = stream.clone();
        let ends_before_the_second_line = stream[..2].to_vec();
        let source: SourceFactory<'static> = {
            let built = Rc::clone(&built);
            Rc::new(move |reading| {
                built.set(built.get() + 1);
                let bytes = if built.get() == 1 {
                    first_build.clone()
                } else {
                    ends_before_the_second_line.clone()
                };
                let length = u64::try_from(bytes.len()).unwrap();
                Box::new(WindowSource::new(
                    Object::held(bytes, WorkMeter::unlimited()),
                    0,
                    length,
                    reading,
                ))
            })
        };
        let mut decoding = pipeline(
            source,
            &[Filter::Flate],
            None,
            Reading::First,
            &WorkMeter::unlimited(),
        )
        .output;
        let mut output = Vec::new();

        let pulled = loop {
            match decoding.pull(&mut output) {
                Ok(true) => {}
                ended => break ended,
            }
        };

        assert!(built.get() > 1, "the stage never read again");
        assert!(
            matches!(pulled, Err(InputError::BeyondTheEnd { length: 2, .. })),
            "{pulled:?}, after {} bytes",
            output.len()
        );
    }

    #[test]
    fn nested_flate_retries_read_their_source_again_once_for_each_filter() {
        let payload = b"payload at the bottom".to_vec();
        for filters in [1usize, 4, 16, 24] {
            let mut stream = payload.clone();
            for _ in 0..filters {
                stream = after_a_first_line_that_inflates_to_nothing(&zlib(&stream));
            }
            let built = Rc::new(Cell::new(0));

            let (output, outcomes) = decoded(
                counted(stream, Rc::clone(&built)),
                &vec![Filter::Flate; filters],
            );

            assert!(output == payload, "{filters} filters");
            assert!(
                outcomes
                    .iter()
                    .all(|outcome| *outcome == StageOutcome::Decoded)
            );
            assert!(
                built.get() <= u64::try_from(filters).unwrap() + 1,
                "{filters} filters built their source {} times",
                built.get()
            );
        }
    }
}
