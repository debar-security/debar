mod ascii85;
mod ascii_hex;
mod first_attempt;
mod flate;
mod lzw;
mod run_length;

use std::cell::Cell;
use std::rc::Rc;

use debar_matching::{ByteWork, WorkMeter};
use debar_platform::input::InputError;

use crate::pdf::objects::Filter;
use crate::pulled::{Pull, Reading, WindowSource};

pub const DECODED_IN_STEPS_OF: u64 = 256 * 1024;
const MOST_OUTPUT_PER_STEP: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StageOutcome {
    Decoded,
    Failed,
    Untouched,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StageReport {
    pub outcome: StageOutcome,
    pub produced: u64,
    pub needed_beyond_the_limit: Option<u64>,
}

impl StageReport {
    const UNFINISHED: Self = Self {
        outcome: StageOutcome::Failed,
        produced: 0,
        needed_beyond_the_limit: None,
    };
}

pub trait Decoded: Pull {
    fn kept_bytes(&self) -> u64;
}

impl Decoded for WindowSource<'_> {
    fn kept_bytes(&self) -> u64 {
        0
    }
}

pub trait Decoder {
    fn decode(&mut self, input: &[u8], last: bool, output: &mut Vec<u8>) -> usize;

    fn kept_bytes(&self) -> u64;

    fn finished(&self) -> Option<StageOutcome>;

    fn needed_beyond_the_limit(&self) -> Option<u64> {
        None
    }

    fn read_again_from(&mut self) -> Option<u64> {
        None
    }

    fn begin_again_at(&mut self, _offset: u64) {}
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

pub type SourceFactory<'a> = Rc<dyn Fn(Reading) -> Box<dyn Decoded + 'a> + 'a>;

struct Chain<'a> {
    source: SourceFactory<'a>,
    places: Vec<PlaceInTheChain>,
    limit: Option<u64>,
    work: WorkMeter,
}

struct PlaceInTheChain {
    filter: Filter,
    report: Rc<Cell<StageReport>>,
    begins_again_at: Cell<Option<u64>>,
}

impl<'a> Chain<'a> {
    fn stages(
        self: &Rc<Self>,
        through: usize,
        reading: Reading,
        built_for: BuiltFor,
    ) -> Box<dyn Decoded + 'a> {
        let mut output = (self.source)(reading);
        for (position, place) in self.places.iter().enumerate().take(through) {
            let mut decoder = decoder(place.filter, self.limit);
            let begins_again_at = place.begins_again_at.get();
            if let Some(offset) = begins_again_at {
                decoder.begin_again_at(offset);
            }
            let begins_at = begins_again_at.unwrap_or(0);
            output = Box::new(FilterStage {
                chain: Rc::clone(self),
                position,
                upstream: output,
                left_to_skip: begins_at,
                input_at: begins_at,
                decoder,
                pending: Vec::new(),
                upstream_finished: false,
                produced: 0,
                report: Rc::clone(&place.report),
                built_for,
            });
        }
        output
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BuiltFor {
    TheDecoding,
    ARetry,
}

impl BuiltFor {
    const fn work(self) -> ByteWork {
        match self {
            Self::TheDecoding => ByteWork::Decoded,
            Self::ARetry => ByteWork::DecodedAgainForARetry,
        }
    }
}

struct FilterStage<'a> {
    chain: Rc<Chain<'a>>,
    position: usize,
    upstream: Box<dyn Decoded + 'a>,
    left_to_skip: u64,
    input_at: u64,
    decoder: Box<dyn Decoder>,
    pending: Vec<u8>,
    upstream_finished: bool,
    produced: u64,
    report: Rc<Cell<StageReport>>,
    built_for: BuiltFor,
}

impl FilterStage<'_> {
    fn refill(&mut self) -> Result<(), InputError> {
        while !self.upstream_finished {
            let held = self.pending.len();
            if !self.upstream.pull(&mut self.pending)? {
                self.upstream_finished = true;
            }
            let skipped = skippable(self.left_to_skip, self.pending.len().saturating_sub(held));
            self.pending.drain(held..held.saturating_add(skipped));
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
        }
        if offset >= self.input_at {
            return;
        }
        self.upstream = self
            .chain
            .stages(self.position, Reading::Again, BuiltFor::ARetry);
        self.upstream_finished = false;
        self.left_to_skip = offset;
        self.input_at = offset;
        self.pending = Vec::new();
    }

    fn finish(&mut self, outcome: StageOutcome) -> Result<(), InputError> {
        self.report.set(StageReport {
            outcome,
            produced: self.produced,
            needed_beyond_the_limit: self.decoder.needed_beyond_the_limit(),
        });
        self.pending.clear();
        while !self.upstream_finished {
            self.pending.clear();
            self.refill()?;
        }
        self.pending.clear();
        Ok(())
    }
}

fn capacity_of(bytes: &Vec<u8>) -> u64 {
    u64::try_from(bytes.capacity()).unwrap_or(u64::MAX)
}

impl Decoded for FilterStage<'_> {
    fn kept_bytes(&self) -> u64 {
        capacity_of(&self.pending)
            .saturating_add(self.decoder.kept_bytes())
            .saturating_add(self.upstream.kept_bytes())
    }
}

fn skippable(left: u64, available: usize) -> usize {
    usize::try_from(left).unwrap_or(usize::MAX).min(available)
}

impl Pull for FilterStage<'_> {
    fn pull(&mut self, into: &mut Vec<u8>) -> Result<bool, InputError> {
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
                    &self.pending,
                    self.upstream_finished,
                    &mut decoded_in_this_step,
                )
                .min(self.pending.len());
            self.pending.drain(..consumed);
            self.input_at = self
                .input_at
                .saturating_add(u64::try_from(consumed).unwrap_or(u64::MAX));
            if let Some(offset) = self.decoder.read_again_from() {
                self.read_again_from(offset);
            }
            let appended = decoded_in_this_step.len();
            self.chain.work.charge_bytes_within_the_budget(
                self.built_for.work(),
                u64::try_from(appended.max(consumed)).unwrap_or(u64::MAX),
            )?;
            into.extend_from_slice(&decoded_in_this_step);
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
    pub output: Box<dyn Decoded + 'a>,
    pub reports: Vec<Rc<Cell<StageReport>>>,
}

pub fn pipeline<'a>(
    source: SourceFactory<'a>,
    filters: &[Filter],
    limit: Option<u64>,
    reading: Reading,
    work: &WorkMeter,
) -> Pipeline<'a> {
    let chain = Rc::new(Chain {
        source,
        places: filters
            .iter()
            .map(|filter| PlaceInTheChain {
                filter: *filter,
                report: Rc::new(Cell::new(StageReport::UNFINISHED)),
                begins_again_at: Cell::new(None),
            })
            .collect(),
        limit,
        work: work.clone(),
    });
    let reports = chain
        .places
        .iter()
        .map(|place| Rc::clone(&place.report))
        .collect();
    let output = chain.stages(filters.len(), reading, BuiltFor::TheDecoding);
    Pipeline { output, reports }
}

fn decoder(filter: Filter, limit: Option<u64>) -> Box<dyn Decoder> {
    match filter {
        Filter::AsciiHex => Box::new(ascii_hex::AsciiHex::new()),
        Filter::Ascii85 => Box::new(ascii85::Ascii85::new()),
        Filter::Flate => Box::new(flate::flate(limit)),
        Filter::Lzw => Box::new(lzw::lzw(limit)),
        Filter::RunLength => Box::new(run_length::RunLength::new(limit)),
        Filter::Fax | Filter::Dct | Filter::Jpx => Box::new(Settled(StageOutcome::Untouched)),
        Filter::Crypt => Box::new(Settled(StageOutcome::Failed)),
    }
}

struct Settled(StageOutcome);

impl Decoder for Settled {
    fn decode(&mut self, input: &[u8], _last: bool, _output: &mut Vec<u8>) -> usize {
        input.len()
    }

    fn kept_bytes(&self) -> u64 {
        0
    }

    fn finished(&self) -> Option<StageOutcome> {
        Some(self.0)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

    use std::io::Write as _;

    use flate2::Compression;
    use flate2::write::ZlibEncoder;

    use debar_matching::WorkMeter;
    use debar_platform::input::{InputError, ObjectBytes};

    use std::cell::Cell;
    use std::rc::Rc;

    use super::{SourceFactory, StageOutcome, StageReport, pipeline};
    use crate::object::Object;
    use crate::pdf::objects::Filter;
    use crate::pulled::{PullFactory, Reading, Regenerated, WindowSource};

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

    #[test]
    fn a_regenerated_pdf_stream_whose_decode_ran_out_of_work_reads_again_from_its_start() {
        let decoded: Vec<u8> = (0..1usize << 20)
            .map(|at| {
                u8::try_from(at % 251)
                    .unwrap()
                    .wrapping_add(u8::try_from(at >> 16).unwrap())
            })
            .collect();
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&decoded).unwrap();
        let compressed = encoder.finish().unwrap();
        let length = u64::try_from(decoded.len()).unwrap();
        let stream_of = |work: &WorkMeter| {
            let compressed = Object::held(compressed.clone(), work.clone());
            let work_of_the_stream = work.clone();
            let factory: PullFactory<'_> = Box::new(move || {
                let compressed = compressed.clone();
                let length = compressed.length();
                let source: SourceFactory<'_> = Rc::new(move |reading| {
                    Box::new(WindowSource::new(compressed.clone(), 0, length, reading))
                });
                pipeline(
                    source,
                    &[Filter::Flate],
                    None,
                    Reading::Again,
                    &work_of_the_stream,
                )
                .output
            });
            Object::regenerable(Box::new(Regenerated::new(factory, length)), work.clone())
        };
        let measuring = WorkMeter::unlimited();
        stream_of(&measuring).read_at(0, &mut [0u8; 4]).unwrap();
        let work = WorkMeter::allowing(measuring.spent() + 1);
        let stream = stream_of(&work);
        stream.read_at(0, &mut [0u8; 4]).unwrap();

        let past_the_work = stream.read_at(length - 4, &mut [0u8; 4]);
        let tail_from = decoded.len() - (256 << 10);
        let mut tail_read_again = vec![0u8; decoded.len() - tail_from];
        let read_again = work.uncharged_while(|| {
            stream.read_at(u64::try_from(tail_from).unwrap(), &mut tail_read_again)
        });

        assert!(matches!(past_the_work, Err(InputError::WorkSpent)));
        assert!(read_again.is_ok(), "{read_again:?}");
        assert!(tail_read_again == decoded[tail_from..]);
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
        let decoding = pipeline(
            source,
            filters,
            None,
            Reading::First,
            &WorkMeter::unlimited(),
        );
        let mut stage = decoding.output;
        let mut into = Vec::new();
        while stage.pull(&mut into).unwrap() {}
        let outcomes = decoding
            .reports
            .iter()
            .map(|report| report.get().outcome)
            .collect();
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
            layers.push(after_a_first_line_that_inflates_to_nothing(&zlib(inner)));
        }
        let stream = hex(layers.last().unwrap());
        let mut filters = vec![Filter::AsciiHex];
        filters.extend([Filter::Flate; RETRIED_FLATE_FILTERS]);
        let built = Rc::new(Cell::new(0));
        let decoding = pipeline(
            counted(stream, Rc::clone(&built)),
            &filters,
            None,
            Reading::First,
            &WorkMeter::unlimited(),
        );
        let mut stage = decoding.output;
        let mut output = Vec::new();

        while stage.pull(&mut output).unwrap() {}

        assert!(output == layers[0]);
        assert!(built.get() > 1, "no stage was rebuilt to read again");
        let reports: Vec<StageReport> =
            decoding.reports.iter().map(|report| report.get()).collect();
        let produced_once: Vec<StageReport> = layers
            .iter()
            .rev()
            .map(|layer| StageReport {
                outcome: StageOutcome::Decoded,
                produced: u64::try_from(layer.len()).unwrap(),
                needed_beyond_the_limit: None,
            })
            .collect();
        assert_eq!(reports, produced_once);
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

    #[test]
    fn output_a_stage_decodes_again_for_a_later_filters_retry_is_charged_at_the_retry_rate() {
        const BYTES_DECODED_AGAIN_FOR_A_RETRY_FOR_A_WORK_UNIT: u64 = 32;
        let payload = b"payload under a retried filter".repeat(10);
        let retried = empty_stored_blocks_then_a_line_then(&zlib(&payload));
        let decoded_again = u64::try_from(retried.len()).unwrap() - 1;
        let work = WorkMeter::unlimited();

        let mut decoding = pipeline(
            held(zlib(&retried)),
            &[Filter::Flate, Filter::Flate],
            None,
            Reading::First,
            &work,
        )
        .output;
        let mut output = Vec::new();
        while decoding.pull(&mut output).unwrap() {}

        assert!(output == payload);
        let charged_again = work.spent() * BYTES_DECODED_AGAIN_FOR_A_RETRY_FOR_A_WORK_UNIT;
        assert!(
            charged_again >= decoded_again,
            "charged {} units for {decoded_again} bytes decoded again for a retry",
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
    fn a_chain_whose_stages_read_again_keeps_no_more_stages_than_its_filters_however_the_retries_nest()
     {
        const FILTERS: usize = 64;
        const MOST_KEPT_BY_ONE_STAGE: u64 = 256 * 1024;
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let payload: Vec<u8> = (0..256 * 1024)
            .map(|_| {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                u8::try_from(state >> 56).unwrap()
            })
            .collect();
        let mut stream = payload.clone();
        for _ in 0..FILTERS {
            stream = after_a_first_line_that_inflates_to_nothing(&zlib(&stream));
        }
        let mut decoding = pipeline(
            held(stream),
            &[Filter::Flate; FILTERS],
            None,
            Reading::First,
            &WorkMeter::unlimited(),
        )
        .output;
        let mut output = Vec::new();
        let mut most_kept = decoding.kept_bytes();

        while decoding.pull(&mut output).unwrap() {
            most_kept = most_kept.max(decoding.kept_bytes());
        }

        assert!(output == payload);
        let bound = u64::try_from(FILTERS).unwrap() * MOST_KEPT_BY_ONE_STAGE;
        assert!(
            most_kept <= bound,
            "{most_kept} bytes kept by a chain of {FILTERS} filters, past {bound}"
        );
    }

    #[test]
    fn a_stage_whose_source_built_again_ends_before_the_offset_it_reads_again_from_is_a_read_error()
    {
        let stream = after_a_first_line_that_inflates_to_nothing(&zlib(b"the second line"));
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
