use debar_platform::input::{InputError, ObjectBytes};
use lzma_rust2::filter::StreamFilter;
use lzma_rust2::{Action, FilterConfig, Lzma2Stream, LzmaStream, Status};

use crate::filter_chain::FilterChain;
use crate::object::Object;
use crate::pulled::{Pull, Reading};
use crate::seven_zip::folder::{BranchFilter, MainCoder, Plan};

const PIECE_BYTES: usize = 64 * 1024;
const SMALLEST_HISTORY: u64 = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    Going,
    Whole,
    Failed,
    HistoryOutgrown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackedStream {
    pub offset: u64,
    pub length: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FolderSource {
    pub main: Option<MainCoder>,
    pub branches: Option<BranchFilter>,
    pub packed: PackedStream,
    pub length: u64,
    pub largest_history: u64,
}

impl FolderSource {
    pub const fn of(plan: Plan, packed: PackedStream, length: u64, largest_history: u64) -> Self {
        Self {
            main: Some(plan.main),
            branches: plan.branches,
            packed,
            length,
            largest_history,
        }
    }

    pub const fn failing(length: u64) -> Self {
        Self {
            main: None,
            branches: None,
            packed: PackedStream {
                offset: 0,
                length: 0,
            },
            length,
            largest_history: 0,
        }
    }

    pub const fn unfiltered(self) -> Self {
        Self {
            branches: None,
            ..self
        }
    }
}

pub struct FolderBytes<'o> {
    archive: Object<'o>,
    reading: Reading,
    packed_at: u64,
    packed_end: u64,
    input: Vec<u8>,
    input_taken: usize,
    coder: Coder,
    branches: Option<FilterChain>,
    length: u64,
    decoded: u64,
    window: u64,
    ending: Ending,
    filtered_to_the_end: bool,
}

enum Coder {
    Copy,
    Lzma(Box<LzmaStream>),
    Lzma2(Box<Lzma2Stream>),
    Done,
}

impl<'o> FolderBytes<'o> {
    pub fn new(archive: Object<'o>, source: FolderSource, reading: Reading) -> Self {
        let packed_start = source.packed.offset.min(archive.length());
        let packed_end = source
            .packed
            .offset
            .saturating_add(source.packed.length)
            .min(archive.length());
        let window = source
            .length
            .min(source.largest_history)
            .max(SMALLEST_HISTORY);
        let coder = match source.main {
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
        };
        let branches = source.branches.map(|filter| {
            let config = match filter {
                BranchFilter::X86 => FilterConfig::new_bcj_x86(0),
                BranchFilter::Arm => FilterConfig::new_bcj_arm(0),
            };
            FilterChain::decoding_in_order(StreamFilter::new(&config).into_iter().collect())
        });
        Self {
            archive,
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
            filtered_to_the_end: false,
        }
    }

    pub const fn ending(&self) -> Ending {
        self.ending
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
                piece.resize(wanted, 0);
            }
            return Ok(());
        }
        match self.coder {
            Coder::Copy => self.copied(piece, wanted)?,
            Coder::Lzma(_) | Coder::Lzma2(_) => self.decompressed(piece, wanted)?,
            Coder::Done => self.ending = Ending::Failed,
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
            Coder::Copy | Coder::Done => return Ok(()),
        };
        let Ok(result) = processed else {
            let produced_before_the_failure = match &self.coder {
                Coder::Lzma(stream) => stream.total_out(),
                Coder::Lzma2(stream) => stream.total_out(),
                Coder::Copy | Coder::Done => 0,
            }
            .saturating_sub(self.decoded);
            piece.truncate(
                usize::try_from(produced_before_the_failure)
                    .unwrap_or(0)
                    .min(wanted),
            );
            let produced = self.decoded.saturating_add(piece.as_slice().length());
            self.ending = if self.window < self.length && produced >= self.window {
                Ending::HistoryOutgrown
            } else {
                Ending::Failed
            };
            return Ok(());
        };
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
            self.ending = Ending::Whole;
        } else if result.bytes_consumed == 0 && result.bytes_produced == 0 {
            self.ending = Ending::Failed;
        }
        Ok(())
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

impl FolderBytes<'_> {
    const fn finished(&self) -> bool {
        self.filtered_to_the_end || matches!(self.ending, Ending::HistoryOutgrown)
    }

    fn settle_the_end(&mut self) -> Result<(), InputError> {
        if matches!(self.coder, Coder::Lzma2(_)) {
            let mut beyond_the_length = Vec::new();
            return self.decompressed(&mut beyond_the_length, 0);
        }
        self.ending = Ending::Whole;
        Ok(())
    }
}

impl Pull for FolderBytes<'_> {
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
        if self.decoded >= self.length && !self.finished() {
            if let Some(branches) = &mut self.branches {
                branches.finish(into);
            }
            self.filtered_to_the_end = true;
        }
        let made = into.len().saturating_sub(before);
        Ok(made > 0 || !self.finished())
    }
}
