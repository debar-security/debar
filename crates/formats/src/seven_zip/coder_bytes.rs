use debar_matching::SetupWork;
use debar_platform::input::{InputError, ObjectBytes};
use lzma_rust2::filter::StreamFilter;
use lzma_rust2::{Action, FilterConfig, Lzma2Stream, LzmaStream, Status};

use crate::filter_chain::FilterChain;
use crate::lzma_history::refers_back_beyond_the_window;
use crate::lzma2_chunks::Lzma2Chunks;
use crate::object::Object;
use crate::pulled::{Pull, Reading};
use crate::seven_zip::folder::{BranchFilter, MainCoder};
use crate::seven_zip::folder_bytes::{Ending, PackedStream};
use crate::seven_zip::ppmd_stream::{PpmdStart, PpmdStep, PpmdStream};

const PIECE_BYTES: usize = 64 * 1024;
const SMALLEST_HISTORY: u64 = 4096;
const FAILURE_SEARCH_BYTES: usize = 64 * 1024;
const LZMA_LITERAL_CONTEXT_VALUES: u8 = 9;
const LZMA_LITERAL_POSITION_VALUES: u8 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoderSource {
    pub main: Option<MainCoder>,
    pub branches: Option<BranchFilter>,
    pub packed: PackedStream,
    pub length: u64,
    pub largest_history: u64,
}

pub struct CoderBytes<'o> {
    archive: Object<'o>,
    source: CoderSource,
    reading: Reading,
    packed_at: u64,
    packed_end: u64,
    input: Vec<u8>,
    input_taken: usize,
    coder: Coder<'o>,
    branches: Option<FilterChain>,
    length: u64,
    decoded: u64,
    window: u64,
    ending: Ending,
    ended_short: bool,
    recovered_by_a_counted_replay: bool,
    filtered_to_the_end: bool,
    lzma2_chunks: Lzma2Chunks,
}

enum Coder<'o> {
    Copy,
    Lzma(Box<LzmaStream>),
    Lzma2(Box<Lzma2Stream>),
    PpmdUnstarted { order: u8, memory: u32 },
    Ppmd(Box<PpmdStream<'o>>),
    Done,
}

impl Coder<'_> {
    fn total_out(&self) -> u64 {
        match self {
            Self::Lzma(stream) => stream.total_out(),
            Self::Lzma2(stream) => stream.total_out(),
            Self::Copy | Self::PpmdUnstarted { .. } | Self::Ppmd(_) | Self::Done => 0,
        }
    }

    fn process(
        &mut self,
        input: &[u8],
        output: &mut [u8],
        action: Action,
    ) -> Option<std::io::Result<lzma_rust2::StreamResult>> {
        match self {
            Self::Lzma(stream) => Some(stream.process(input, output, action)),
            Self::Lzma2(stream) => Some(stream.process(input, output, action)),
            Self::Copy | Self::PpmdUnstarted { .. } | Self::Ppmd(_) | Self::Done => None,
        }
    }
}

impl CoderSource {
    fn history_window(self) -> u64 {
        self.length.min(self.largest_history).max(SMALLEST_HISTORY)
    }
}

impl<'o> CoderBytes<'o> {
    pub fn new(
        archive: Object<'o>,
        source: CoderSource,
        reading: Reading,
    ) -> Result<Self, InputError> {
        if let Some(setup) = setup_of(&source) {
            archive.work().charge_setup_within_the_budget(setup)?;
        }
        let packed_start = source.packed.offset.min(archive.length());
        let packed_end = source
            .packed
            .offset
            .saturating_add(source.packed.length)
            .min(archive.length());
        let window = source.history_window();
        let coder = main_coder(&source, window);
        let branches = source.branches.map(|filter| {
            let config = match filter {
                BranchFilter::X86 => FilterConfig::new_bcj_x86(0),
                BranchFilter::Arm => FilterConfig::new_bcj_arm(0),
            };
            FilterChain::decoding_in_order(StreamFilter::new(&config).into_iter().collect())
        });
        Ok(Self {
            lzma2_chunks: Lzma2Chunks::new(archive.work()),
            archive,
            source,
            reading,
            packed_at: packed_start,
            packed_end,
            input: Vec::new(),
            input_taken: 0,
            ending: if coder.is_some() {
                Ending::Going
            } else {
                Ending::Failed
            },
            coder: coder.unwrap_or(Coder::Done),
            branches,
            length: source.length,
            decoded: 0,
            window,
            ended_short: false,
            recovered_by_a_counted_replay: false,
            filtered_to_the_end: false,
        })
    }

    pub const fn ending(&self) -> Ending {
        self.ending
    }

    pub const fn ended_short(&self) -> bool {
        self.ended_short
    }

    pub fn only_zeros_left(&self) -> Option<u64> {
        let decoder_ended = matches!(self.ending, Ending::Whole | Ending::Failed);
        (decoder_ended && self.branches.is_none() && !self.finished())
            .then(|| self.length.saturating_sub(self.decoded))
    }

    fn next_decoded(&mut self, piece: &mut Vec<u8>) -> Result<(), InputError> {
        let wanted = usize::try_from(self.length.saturating_sub(self.decoded))
            .unwrap_or(usize::MAX)
            .min(PIECE_BYTES);
        if self.ending != Ending::Going {
            if self.ending != Ending::HistoryOutgrown {
                self.archive.charge_decoded(wanted)?;
                piece.resize(wanted, 0);
            }
            return Ok(());
        }
        match self.coder {
            Coder::Copy => self.copied(piece, wanted)?,
            Coder::Lzma(_) | Coder::Lzma2(_) => self.decompressed(piece, wanted)?,
            Coder::PpmdUnstarted { .. } | Coder::Ppmd(_) => self.ppmd_decoded(piece, wanted)?,
            Coder::Done => self.ending = Ending::Failed,
        }
        if std::mem::take(&mut self.recovered_by_a_counted_replay) {
            return Ok(());
        }
        self.archive.charge_decoded(piece.len())
    }

    fn copied(&mut self, piece: &mut Vec<u8>, wanted: usize) -> Result<(), InputError> {
        let available = usize::try_from(self.packed_end.saturating_sub(self.packed_at))
            .unwrap_or(usize::MAX)
            .min(wanted);
        piece.resize(available, 0);
        self.read_packed(piece)?;
        self.packed_at = self.packed_at.saturating_add(piece.as_slice().length());
        if available < wanted {
            self.ending = Ending::Failed;
        } else if self.decoded.saturating_add(piece.as_slice().length()) >= self.length {
            self.ending = Ending::Whole;
        }
        Ok(())
    }

    fn decompressed(&mut self, piece: &mut Vec<u8>, wanted: usize) -> Result<(), InputError> {
        if self.input_taken >= self.input.len() {
            self.refill()?;
        }
        let input = self.input.get(self.input_taken..).unwrap_or_default();
        let room = if wanted == 0 { 1 } else { wanted };
        piece.resize(room, 0);
        let action = if input.is_empty() {
            Action::Finish
        } else {
            Action::Run
        };
        let processed = match &mut self.coder {
            Coder::Lzma(stream) => stream.process(input, piece, action),
            Coder::Lzma2(stream) => stream.process(input, piece, action),
            Coder::Copy | Coder::PpmdUnstarted { .. } | Coder::Ppmd(_) | Coder::Done => {
                return Ok(());
            }
        };
        let result = match processed {
            Ok(result) => result,
            Err(error) => return self.decoding_failed(piece, &error),
        };
        if matches!(self.coder, Coder::Lzma2(_)) {
            self.lzma2_chunks
                .consumed(input.get(..result.bytes_consumed).unwrap_or_default())?;
        }
        self.input_taken = self.input_taken.saturating_add(result.bytes_consumed);
        piece.truncate(result.bytes_produced);
        if wanted == 0 && !piece.is_empty() {
            piece.clear();
            self.ending = Ending::Failed;
            return Ok(());
        }
        let at_the_end = self.decoded.saturating_add(piece.as_slice().length()) >= self.length;
        let lzma_ends_with_its_length = matches!(self.coder, Coder::Lzma(_)) && at_the_end;
        if result.status == Status::StreamEnd || lzma_ends_with_its_length {
            self.ended_short = !at_the_end;
            self.ending = Ending::Whole;
        } else if result.bytes_consumed == 0 && result.bytes_produced == 0 {
            self.ending = Ending::Failed;
        }
        Ok(())
    }

    fn ppmd_decoded(&mut self, piece: &mut Vec<u8>, wanted: usize) -> Result<(), InputError> {
        if let Coder::PpmdUnstarted { order, memory } = self.coder {
            let started = PpmdStream::start(
                &self.archive,
                self.source.packed,
                order,
                memory,
                self.reading,
            )?;
            self.coder = match started {
                PpmdStart::Started(stream) => Coder::Ppmd(stream),
                PpmdStart::Failed => Coder::Done,
            };
        }
        let Coder::Ppmd(stream) = &mut self.coder else {
            self.ending = Ending::Failed;
            return Ok(());
        };
        let reaches_the_end = self
            .decoded
            .saturating_add(u64::try_from(wanted).unwrap_or(u64::MAX))
            >= self.length;
        match stream.decode(piece, wanted, reaches_the_end)? {
            PpmdStep::Going if reaches_the_end => self.ending = Ending::Whole,
            PpmdStep::Going => {}
            PpmdStep::Failed => {
                self.coder = Coder::Done;
                self.ending = Ending::Failed;
            }
        }
        Ok(())
    }

    fn decoding_failed(
        &mut self,
        piece: &mut Vec<u8>,
        error: &std::io::Error,
    ) -> Result<(), InputError> {
        self.recovered_by_a_counted_replay = true;
        let most = piece.len();
        self.coder = Coder::Done;
        *piece = if self.decoded >= self.length {
            Vec::new()
        } else {
            self.decoded_again_up_to_the_failure(most)?
        };
        piece.truncate(
            usize::try_from(self.length.saturating_sub(self.decoded)).unwrap_or(usize::MAX),
        );
        let produced = self.decoded.saturating_add(piece.as_slice().length());
        self.ending = if self.window < self.length
            && produced >= self.window
            && refers_back_beyond_the_window(error)
        {
            Ending::HistoryOutgrown
        } else {
            Ending::Failed
        };
        Ok(())
    }

    fn decoded_again_up_to_the_failure(&self, most: usize) -> Result<Vec<u8>, InputError> {
        let mut before_the_failure = Vec::new();
        let Some(mut coder) = main_coder(&self.source, self.window) else {
            return Ok(before_the_failure);
        };
        let failed_call_from = self.packed_at.saturating_sub(
            self.input
                .as_slice()
                .length()
                .saturating_sub(u64::try_from(self.input_taken).unwrap_or(u64::MAX)),
        );
        let mut packed_at = self.source.packed.offset.min(self.archive.length());
        let mut input = Vec::new();
        let mut input_taken = 0usize;
        let mut out = vec![0u8; FAILURE_SEARCH_BYTES];
        loop {
            if input_taken >= input.len() {
                let available = usize::try_from(self.packed_end.saturating_sub(packed_at))
                    .unwrap_or(usize::MAX)
                    .min(PIECE_BYTES);
                input.resize(available, 0);
                if !input.is_empty() {
                    self.archive.read_again_at(packed_at, &mut input)?;
                }
                packed_at = packed_at.saturating_add(input.as_slice().length());
                input_taken = 0;
            }
            let fresh = input.get(input_taken..).unwrap_or_default();
            let fed_from = packed_at.saturating_sub(fresh.length());
            let fed = usize::try_from(failed_call_from.saturating_sub(fed_from))
                .unwrap_or(usize::MAX)
                .max(1);
            let fresh = fresh.get(..fed.min(fresh.len())).unwrap_or_default();
            let action = if fresh.is_empty() {
                Action::Finish
            } else {
                Action::Run
            };
            let before_the_call = coder.total_out();
            let Some(processed) = coder.process(fresh, &mut out, action) else {
                break;
            };
            let produced = usize::try_from(coder.total_out().saturating_sub(before_the_call))
                .unwrap_or(0)
                .min(out.len());
            self.archive.count_decoded_after_the_budget(produced);
            let already_handed = usize::try_from(self.decoded.saturating_sub(before_the_call))
                .unwrap_or(usize::MAX)
                .min(produced);
            let room = most.saturating_sub(before_the_failure.len());
            let kept = produced.min(already_handed.saturating_add(room));
            before_the_failure.extend_from_slice(out.get(already_handed..kept).unwrap_or_default());
            if before_the_failure.len() >= most {
                break;
            }
            let Ok(result) = processed else {
                break;
            };
            input_taken = input_taken.saturating_add(result.bytes_consumed);
            let stuck = result.bytes_consumed == 0 && result.bytes_produced == 0;
            if stuck || result.status == Status::StreamEnd {
                break;
            }
        }
        Ok(before_the_failure)
    }

    fn refill(&mut self) -> Result<(), InputError> {
        let available = usize::try_from(self.packed_end.saturating_sub(self.packed_at))
            .unwrap_or(usize::MAX)
            .min(PIECE_BYTES);
        let mut fresh = std::mem::take(&mut self.input);
        fresh.resize(available, 0);
        self.read_packed(&mut fresh)?;
        self.packed_at = self.packed_at.saturating_add(fresh.as_slice().length());
        self.input = fresh;
        self.input_taken = 0;
        Ok(())
    }

    fn read_packed(&self, into: &mut [u8]) -> Result<(), InputError> {
        if into.is_empty() {
            return Ok(());
        }
        match self.reading {
            Reading::First => self.archive.read_at(self.packed_at, into),
            Reading::Again => self.archive.read_again_at(self.packed_at, into),
        }
    }
}

impl CoderBytes<'_> {
    const fn finished(&self) -> bool {
        self.filtered_to_the_end || matches!(self.ending, Ending::HistoryOutgrown)
    }

    fn settle_the_end(&mut self) -> Result<(), InputError> {
        if matches!(self.coder, Coder::Lzma2(_)) {
            let mut beyond_the_length = Vec::new();
            return self.decompressed(&mut beyond_the_length, 0);
        }
        if matches!(self.coder, Coder::PpmdUnstarted { .. } | Coder::Ppmd(_)) {
            let mut beyond_the_length = Vec::new();
            return self.ppmd_decoded(&mut beyond_the_length, 0);
        }
        self.ending = Ending::Whole;
        Ok(())
    }
}

fn setup_of(source: &CoderSource) -> Option<SetupWork> {
    match source.main {
        Some(MainCoder::Lzma { properties }) => {
            let literal_bits = u32::from(properties % LZMA_LITERAL_CONTEXT_VALUES);
            let position_bits =
                u32::from(properties / LZMA_LITERAL_CONTEXT_VALUES % LZMA_LITERAL_POSITION_VALUES);
            Some(SetupWork::LzmaModel {
                literal_coders: 1u64
                    .checked_shl(literal_bits.saturating_add(position_bits))
                    .unwrap_or(u64::MAX),
            })
        }
        Some(MainCoder::Lzma2) => Some(SetupWork::Lzma2Decoder),
        Some(MainCoder::Copy | MainCoder::Ppmd { .. }) | None => None,
    }
}

fn main_coder<'o>(source: &CoderSource, window: u64) -> Option<Coder<'o>> {
    match source.main {
        Some(MainCoder::Copy) if source.packed.length == source.length => Some(Coder::Copy),
        Some(MainCoder::Copy) | None => None,
        Some(MainCoder::Lzma { properties }) => u32::try_from(window).ok().and_then(|window| {
            LzmaStream::new_with_props(source.length, properties, window, None)
                .ok()
                .map(|stream| Coder::Lzma(Box::new(stream)))
        }),
        Some(MainCoder::Lzma2) => u32::try_from(window)
            .ok()
            .map(|window| Coder::Lzma2(Box::new(Lzma2Stream::new(window)))),
        Some(MainCoder::Ppmd { order, memory }) => Some(Coder::PpmdUnstarted { order, memory }),
    }
}

impl Pull for CoderBytes<'_> {
    fn pull(&mut self, into: &mut Vec<u8>) -> Result<bool, InputError> {
        if self.finished() {
            return Ok(false);
        }
        let mut piece = Vec::new();
        while piece.is_empty() && self.decoded < self.length && !self.finished() {
            self.next_decoded(&mut piece)?;
        }
        self.decoded = self.decoded.saturating_add(piece.as_slice().length());
        while self.decoded >= self.length && self.ending == Ending::Going {
            self.settle_the_end()?;
        }
        let before = into.len();
        match &mut self.branches {
            Some(branches) => branches.push(&piece, into),
            None => into.append(&mut piece),
        }
        let decoding_ended = self.decoded >= self.length || self.ending == Ending::HistoryOutgrown;
        if decoding_ended && !self.filtered_to_the_end {
            if let Some(branches) = &mut self.branches {
                branches.finish(into);
            }
            self.filtered_to_the_end = true;
        }
        let made = into.len().saturating_sub(before);
        Ok(made > 0 || !self.finished())
    }
}
