mod ascii85;
mod ascii_hex;
mod first_attempt;
mod flate;
mod lzw;
mod run_length;

use std::cell::Cell;
use std::rc::Rc;

use debar_platform::input::InputError;

use crate::pdf::objects::Filter;
use crate::pulled::{Pull, PullFactory, Reading};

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

pub trait Decoder {
    fn decode(&mut self, input: &[u8], last: bool, output: &mut Vec<u8>) -> usize;

    fn finished(&self) -> Option<StageOutcome>;

    fn needed_beyond_the_limit(&self) -> Option<u64> {
        None
    }

    fn read_again_from(&mut self) -> Option<u64> {
        None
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

struct FilterStage<'a> {
    upstream: Box<dyn Pull + 'a>,
    upstream_again: PullFactory<'a>,
    skipped_before_the_input_wanted: u64,
    decoder: Box<dyn Decoder>,
    pending: Vec<u8>,
    decoded_in_this_step: Vec<u8>,
    upstream_finished: bool,
    produced: u64,
    report: Rc<Cell<StageReport>>,
}

impl FilterStage<'_> {
    fn refill(&mut self) -> Result<(), InputError> {
        loop {
            if !self.upstream_finished && !self.upstream.pull(&mut self.pending)? {
                self.upstream_finished = true;
            }
            let skipped = usize::try_from(self.skipped_before_the_input_wanted)
                .unwrap_or(usize::MAX)
                .min(self.pending.len());
            self.pending.drain(..skipped);
            self.skipped_before_the_input_wanted = self
                .skipped_before_the_input_wanted
                .saturating_sub(u64::try_from(skipped).unwrap_or(u64::MAX));
            if self.skipped_before_the_input_wanted == 0 || self.upstream_finished {
                return Ok(());
            }
        }
    }

    fn read_again_from(&mut self, offset: u64) {
        self.upstream = (self.upstream_again)();
        self.upstream_finished = false;
        self.pending.clear();
        self.skipped_before_the_input_wanted = offset;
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

impl Pull for FilterStage<'_> {
    fn pull(&mut self, into: &mut Vec<u8>) -> Result<bool, InputError> {
        loop {
            if let Some(outcome) = self.decoder.finished() {
                self.finish(outcome)?;
                return Ok(false);
            }
            if self.pending.is_empty() {
                self.refill()?;
            }
            self.decoded_in_this_step.clear();
            let consumed = self
                .decoder
                .decode(
                    &self.pending,
                    self.upstream_finished,
                    &mut self.decoded_in_this_step,
                )
                .min(self.pending.len());
            self.pending.drain(..consumed);
            if let Some(offset) = self.decoder.read_again_from() {
                self.read_again_from(offset);
            }
            into.extend_from_slice(&self.decoded_in_this_step);
            let appended = self.decoded_in_this_step.len();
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
    pub reports: Vec<Rc<Cell<StageReport>>>,
}

pub fn pipeline<'a>(
    source: &SourceFactory<'a>,
    filters: &[Filter],
    limit: Option<u64>,
    reading: Reading,
) -> Pipeline<'a> {
    let mut output = source(reading);
    let mut reports = Vec::with_capacity(filters.len());
    for (stage, filter) in filters.iter().enumerate() {
        let report = Rc::new(Cell::new(StageReport::UNFINISHED));
        reports.push(Rc::clone(&report));
        output = Box::new(FilterStage {
            upstream: output,
            upstream_again: upstream_again(source, filters.get(..stage).unwrap_or_default(), limit),
            skipped_before_the_input_wanted: 0,
            decoder: decoder(*filter, limit),
            pending: Vec::new(),
            decoded_in_this_step: Vec::new(),
            upstream_finished: false,
            produced: 0,
            report,
        });
    }
    Pipeline { output, reports }
}

fn upstream_again<'a>(
    source: &SourceFactory<'a>,
    earlier_filters: &[Filter],
    limit: Option<u64>,
) -> PullFactory<'a> {
    let source = Rc::clone(source);
    let earlier_filters = earlier_filters.to_vec();
    Box::new(move || pipeline(&source, &earlier_filters, limit, Reading::Again).output)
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

    use std::rc::Rc;

    use super::{SourceFactory, pipeline};
    use crate::object::Object;
    use crate::pdf::objects::Filter;
    use crate::pulled::{Reading, WindowSource};

    fn held(stream: Vec<u8>) -> SourceFactory<'static> {
        let length = u64::try_from(stream.len()).unwrap();
        let object = Object::held(stream);
        Rc::new(move |reading| Box::new(WindowSource::new(object.clone(), 0, length, reading)))
    }

    #[test]
    fn a_stage_pulled_into_bytes_already_held_decodes_the_whole_stream() {
        let decoded = vec![b'a'; 300 * 1024];
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&decoded).unwrap();
        let compressed = encoder.finish().unwrap();
        let mut stage = pipeline(&held(compressed), &[Filter::Flate], None, Reading::First).output;
        let already_held = 100 * 1024;
        let mut into = vec![0u8; already_held];

        while stage.pull(&mut into).unwrap() {}

        assert_eq!(into.len() - already_held, decoded.len());
    }

    fn zlib(contents: &[u8]) -> Vec<u8> {
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(contents).unwrap();
        encoder.finish().unwrap()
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

    fn decoded(stream: Vec<u8>, filters: &[Filter]) -> Vec<u8> {
        let mut stage = pipeline(&held(stream), filters, None, Reading::First).output;
        let mut into = Vec::new();
        while stage.pull(&mut into).unwrap() {}
        into
    }

    #[test]
    fn a_flate_stream_failing_after_megabytes_without_output_is_inflated_again_from_its_second_line()
     {
        let contents = b"the second line holds the zlib stream".repeat(100);
        let stream = empty_stored_blocks_then_a_line_then(&zlib(&contents));

        assert_eq!(decoded(stream, &[Filter::Flate]), contents);
    }

    #[test]
    fn a_flate_stage_after_another_filter_reads_that_filter_s_output_again_for_its_second_attempt()
    {
        let contents = b"the second line holds the zlib stream".repeat(100);
        let flate_input = empty_stored_blocks_then_a_line_then(&zlib(&contents));
        let hex: Vec<u8> = flate_input
            .iter()
            .flat_map(|byte| format!("{byte:02x}").into_bytes())
            .chain(*b">")
            .collect();

        assert_eq!(decoded(hex, &[Filter::AsciiHex, Filter::Flate]), contents);
    }
}
