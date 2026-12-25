use debar_matching::{ByteWork, SetupWork};
use debar_platform::input::{InputError, ObjectBytes};
use lzma_rust2::FilterConfig;
use lzma_rust2::filter::StreamFilter;

use crate::branch_checkpoints::{
    BranchCheckpoints, SequentialBranches, SequentialConversion, checkpoints_held_bytes,
};
use crate::branch_conversion::{BranchesConverted, LocalBranches};
use crate::decoder_history::{DecoderMemory, HistoryCharged};
use crate::filter_chain::FilterChain;
use crate::filtered_history::{FilterUndone, FilteredOutputKept};
use crate::lzma_decoder::{LzmaBounds, LzmaDecoder, LzmaProperties, LzmaStop};
use crate::lzma_history::{OutputKept, OutputSoFar, RECENT_OUTPUT_BYTES};
use crate::lzma2_decoder::{Lzma2Decoder, Lzma2Stop};
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::pulled::{Pull, Reading};
use crate::seven_zip::folder::{BranchFilter, MainCoder};
use crate::seven_zip::folder_bytes::{Ending, PackedStream};
use crate::seven_zip::ppmd_stream::{PpmdStart, PpmdStep, PpmdStream};

pub const PIECE_BYTES: usize = 64 * 1024;
const MOST_END_MARKER_BYTES: u64 = 21;
const SMALLEST_HISTORY: u64 = 4096;
const BUFFERS_GROW_TO: u64 = 2;
const LZMA2_CHUNK_STATE_HELD_BYTES: u64 = 32 * 1024;
const PPMD_STREAM_HELD_BYTES: u64 = 24 * 1024;
const LZMA_LITERAL_CONTEXT_VALUES: u8 = 9;
const LZMA_LITERAL_POSITION_VALUES: u8 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoderSource {
    pub main: Option<MainCoder>,
    pub branches: Option<BranchFilter>,
    pub packed: PackedStream,
    pub length: u64,
    pub history: CoderHistory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoderHistory {
    ReadBackFromTheFolder,
    HeldInMemory,
}

pub struct CoderBytes<'o> {
    archive: Object<'o>,
    source: CoderSource,
    decoder_memory: DecoderMemory,
    reading: Reading,
    packed_at: u64,
    packed_end: u64,
    input: Vec<u8>,
    input_taken: usize,
    coder: Coder<'o>,
    branches: Option<FilterChain>,
    undone: Option<FilterUndone>,
    length: u64,
    decoded: u64,
    ending: Ending,
    ended_short: bool,
    input_short: bool,
    filtered_to_the_end: bool,
    failed_at: Option<u64>,
    read_apart: Option<Object<'o>>,
    end_marker_bytes: u64,
}

enum Coder<'o> {
    Copy,
    Lzma {
        decoder: Box<LzmaDecoder>,
        _tables_charged: HistoryCharged,
    },
    Lzma2(Box<Lzma2Decoder>),
    PpmdUnstarted {
        order: u8,
        memory: u32,
    },
    Ppmd {
        stream: Box<PpmdStream<'o>>,
        _model_charged: HistoryCharged,
    },
    Done,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Decompressed {
    Going,
    GoingInsideAMatch,
    InputShort,
    StreamEnded,
    Failed,
    HistoryOutgrown,
}

pub fn held_for_pieces_of(length: u64) -> u64 {
    let piece = u64::try_from(PIECE_BYTES).unwrap_or(u64::MAX);
    length.min(piece).saturating_mul(BUFFERS_GROW_TO)
}

impl CoderSource {
    pub fn held_outside_the_decoder_memory(self) -> u64 {
        let input = held_for_pieces_of(self.packed.length);
        let reads_back = self.history == CoderHistory::ReadBackFromTheFolder;
        let window = if reads_back {
            self.length.clamp(SMALLEST_HISTORY, RECENT_OUTPUT_BYTES)
        } else {
            0
        };
        let (coder, dictionary) = match self.main {
            Some(MainCoder::Lzma { dictionary, .. }) => (input.saturating_add(window), dictionary),
            Some(MainCoder::Lzma2 { dictionary }) => (
                input
                    .saturating_add(window)
                    .saturating_add(LZMA2_CHUNK_STATE_HELD_BYTES),
                dictionary,
            ),
            Some(MainCoder::Ppmd { .. }) => (input.saturating_add(PPMD_STREAM_HELD_BYTES), 0),
            Some(MainCoder::Copy) | None => (0, 0),
        };
        let branches = match self.branches {
            Some(BranchFilter::X86) if reads_back && dictionary > 0 => {
                held_for_pieces_of(self.length)
                    .saturating_mul(2)
                    .saturating_add(checkpoints_held_bytes(
                        u64::from(dictionary).min(self.length),
                    ))
            }
            Some(_) => held_for_pieces_of(self.length),
            None => 0,
        };
        coder.saturating_add(branches)
    }

    fn history_window(self, decoder_memory: &DecoderMemory) -> u64 {
        let held = match self.history {
            CoderHistory::ReadBackFromTheFolder => RECENT_OUTPUT_BYTES,
            CoderHistory::HeldInMemory => decoder_memory.room_left(),
        };
        self.length.min(held).max(SMALLEST_HISTORY)
    }

    fn undone(self) -> Option<FilterUndone> {
        if self.history != CoderHistory::ReadBackFromTheFolder {
            return None;
        }
        let dictionary = match self.main? {
            MainCoder::Lzma { dictionary, .. } | MainCoder::Lzma2 { dictionary } => dictionary,
            MainCoder::Copy | MainCoder::Ppmd { .. } => return None,
        };
        Some(match self.branches {
            None => FilterUndone::NoFilter,
            Some(BranchFilter::X86) => FilterUndone::SequentialBranches(BranchCheckpoints::new(
                SequentialConversion {
                    branches: SequentialBranches::X86,
                    start: 0,
                },
                dictionary,
            )),
            Some(BranchFilter::Arm) => FilterUndone::Branches(BranchesConverted {
                branches: LocalBranches::Arm,
                start: 0,
            }),
        })
    }
}

impl<'o> CoderBytes<'o> {
    pub fn new(
        archive: Object<'o>,
        source: CoderSource,
        reading: Reading,
        decoder_memory: DecoderMemory,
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
        let (ending, coder) = match main_coder(&source, &decoder_memory) {
            Ok(coder) => (Ending::Going, coder),
            Err(ending) => (ending, Coder::Done),
        };
        let branches = source.branches.map(|filter| {
            let config = match filter {
                BranchFilter::X86 => FilterConfig::new_bcj_x86(0),
                BranchFilter::Arm => FilterConfig::new_bcj_arm(0),
            };
            FilterChain::decoding_in_order(StreamFilter::new(&config).into_iter().collect())
        });
        Ok(Self {
            archive,
            source,
            decoder_memory,
            reading,
            packed_at: packed_start,
            packed_end,
            input: Vec::new(),
            input_taken: 0,
            ending,
            coder,
            branches,
            undone: source.undone(),
            length: source.length,
            decoded: 0,
            ended_short: false,
            input_short: false,
            filtered_to_the_end: false,
            failed_at: None,
            read_apart: None,
            end_marker_bytes: 0,
        })
    }

    #[must_use]
    pub fn accounting_for_its_end_through(mut self, read_apart: Option<Object<'o>>) -> Self {
        self.read_apart = read_apart;
        self
    }

    pub const fn ending(&self) -> Ending {
        self.ending
    }

    pub fn packed_read(&self) -> ObjectWindow {
        let read_to = match (&self.coder, self.ending) {
            (Coder::Ppmd { .. }, Ending::Whole) => self.packed_end,
            _ => self
                .packed_end
                .saturating_sub(self.packed_left())
                .saturating_add(self.end_marker_bytes),
        };
        let offset = self.source.packed.offset;
        ObjectWindow {
            offset,
            length: read_to.saturating_sub(offset),
        }
    }

    pub const fn ended_short(&self) -> bool {
        self.ended_short
    }

    pub const fn failed_at(&self) -> Option<u64> {
        self.failed_at
    }

    pub fn only_zeros_left(&self) -> Option<u64> {
        let decoder_ended = matches!(self.ending, Ending::Whole | Ending::Failed);
        (decoder_ended && self.branches.is_none() && !self.finished())
            .then(|| self.length.saturating_sub(self.decoded))
    }

    fn next_decoded(
        &mut self,
        piece: &mut Vec<u8>,
        kept: Option<&dyn OutputSoFar>,
    ) -> Result<(), InputError> {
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
            Coder::Lzma { .. } | Coder::Lzma2(_) => self.decompressed(piece, wanted, kept)?,
            Coder::PpmdUnstarted { .. } | Coder::Ppmd { .. } => self.ppmd_decoded(piece, wanted)?,
            Coder::Done => self.ending = Ending::Failed,
        }
        if self.ending == Ending::Failed {
            self.failed_at = Some(self.decoded.saturating_add(piece.as_slice().length()));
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

    fn decompressed(
        &mut self,
        piece: &mut Vec<u8>,
        wanted: usize,
        kept: Option<&dyn OutputSoFar>,
    ) -> Result<(), InputError> {
        if self.input_taken >= self.input.len() || std::mem::take(&mut self.input_short) {
            self.refill()?;
        }
        let input = self.input.get(self.input_taken..).unwrap_or_default();
        let room = if wanted == 0 { 1 } else { wanted };
        piece.clear();
        let work = self.archive.work();
        let mut earlier = kept
            .zip(self.undone.as_ref())
            .map(|(kept, filter)| FilteredOutputKept {
                kept: OutputKept {
                    kept_so_far: kept,
                    output_starts_at: 0,
                    work: &work,
                },
                filter,
            });
        let (consumed, decompressed) = match &mut self.coder {
            Coder::Lzma { decoder, .. } => {
                let step = match &mut earlier {
                    Some(earlier) => decoder.decode_reading_back(input, piece, room, earlier)?,
                    None => decoder.decode(input, piece, room),
                };
                (step.consumed, lzma_step(step.stop))
            }
            Coder::Lzma2(decoder) => {
                let step = match &mut earlier {
                    Some(earlier) => decoder.decode_reading_back(input, piece, room, earlier)?,
                    None => decoder.decode(input, piece, room),
                };
                for _ in 0..step.chunks_begun {
                    self.archive
                        .work()
                        .charge_setup_within_the_budget(SetupWork::Lzma2Chunk)?;
                }
                (step.consumed, lzma2_step(step.stop))
            }
            Coder::Copy | Coder::PpmdUnstarted { .. } | Coder::Ppmd { .. } | Coder::Done => {
                return Ok(());
            }
        };
        self.input_taken = self.input_taken.saturating_add(consumed);
        if wanted == 0 && !piece.is_empty() {
            piece.clear();
            self.ending = Ending::Failed;
            return Ok(());
        }
        let at_the_end = self.decoded.saturating_add(piece.as_slice().length()) >= self.length;
        let lzma_ends_with_its_length = matches!(self.coder, Coder::Lzma { .. }) && at_the_end;
        let packed_used_up = self.packed_at >= self.packed_end;
        match decompressed {
            Decompressed::StreamEnded => {
                self.ended_short = !at_the_end;
                self.ending = Ending::Whole;
            }
            Decompressed::Going | Decompressed::InputShort if lzma_ends_with_its_length => {
                self.ending = Ending::Whole;
                self.take_an_end_marker_after_the_length()?;
            }
            Decompressed::GoingInsideAMatch if at_the_end => self.ending = Ending::Failed,
            Decompressed::InputShort if packed_used_up => self.ending = Ending::Failed,
            Decompressed::InputShort => self.input_short = true,
            Decompressed::Going | Decompressed::GoingInsideAMatch => {}
            Decompressed::Failed => self.ending = Ending::Failed,
            Decompressed::HistoryOutgrown => self.ending = Ending::HistoryOutgrown,
        }
        Ok(())
    }

    fn ppmd_decoded(&mut self, piece: &mut Vec<u8>, wanted: usize) -> Result<(), InputError> {
        if let Coder::PpmdUnstarted { order, memory } = self.coder {
            let Ok(model) = self.decoder_memory.charged(u64::from(memory)) else {
                self.coder = Coder::Done;
                self.ending = Ending::HistoryOutgrown;
                return Ok(());
            };
            let started = PpmdStream::start(
                &self.archive,
                self.source.packed,
                order,
                memory,
                self.reading,
            )?;
            self.coder = match started {
                PpmdStart::Started(stream) => Coder::Ppmd {
                    stream,
                    _model_charged: model,
                },
                PpmdStart::Failed => Coder::Done,
            };
        }
        let Coder::Ppmd { stream, .. } = &mut self.coder else {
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

    fn packed_left(&self) -> u64 {
        let held = self.input.len().saturating_sub(self.input_taken);
        self.packed_end
            .saturating_sub(self.packed_at)
            .saturating_add(u64::try_from(held).unwrap_or(u64::MAX))
    }

    fn take_an_end_marker_after_the_length(&mut self) -> Result<(), InputError> {
        let left = self.packed_left();
        if left == 0 || left > MOST_END_MARKER_BYTES {
            return Ok(());
        }
        let (Some(read_apart), Coder::Lzma { decoder, .. }) = (&self.read_apart, &mut self.coder)
        else {
            return Ok(());
        };
        let mut rest = self
            .input
            .get(self.input_taken..)
            .unwrap_or_default()
            .to_vec();
        let held = rest.len();
        rest.resize(usize::try_from(left).unwrap_or(held), 0);
        match read_apart.read_at(self.packed_at, rest.get_mut(held..).unwrap_or_default()) {
            Ok(()) => {}
            Err(InputError::WorkSpent) => return Ok(()),
            Err(error) => return Err(error),
        }
        let step = decoder.decode(&rest, &mut Vec::new(), 1);
        if step.stop == LzmaStop::EndMarker {
            self.end_marker_bytes = u64::try_from(step.consumed).unwrap_or(0);
        }
        Ok(())
    }

    fn refill(&mut self) -> Result<(), InputError> {
        let available = usize::try_from(self.packed_end.saturating_sub(self.packed_at))
            .unwrap_or(usize::MAX)
            .min(PIECE_BYTES);
        let mut input = std::mem::take(&mut self.input);
        input.drain(..self.input_taken.min(input.len()));
        let unread = input.len();
        input.resize(unread.saturating_add(available), 0);
        self.read_packed(input.get_mut(unread..).unwrap_or_default())?;
        self.packed_at = self
            .packed_at
            .saturating_add(u64::try_from(available).unwrap_or(u64::MAX));
        self.input = input;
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
            return self.decompressed(&mut beyond_the_length, 0, None);
        }
        if matches!(self.coder, Coder::PpmdUnstarted { .. } | Coder::Ppmd { .. }) {
            let mut beyond_the_length = Vec::new();
            return self.ppmd_decoded(&mut beyond_the_length, 0);
        }
        self.ending = Ending::Whole;
        self.take_an_end_marker_after_the_length()
    }
}

fn setup_of(source: &CoderSource) -> Option<SetupWork> {
    match source.main {
        Some(MainCoder::Lzma { properties, .. }) => {
            let literal_bits = u32::from(properties % LZMA_LITERAL_CONTEXT_VALUES);
            let position_bits =
                u32::from(properties / LZMA_LITERAL_CONTEXT_VALUES % LZMA_LITERAL_POSITION_VALUES);
            Some(SetupWork::LzmaModel {
                literal_coders: 1u64
                    .checked_shl(literal_bits.saturating_add(position_bits))
                    .unwrap_or(u64::MAX),
            })
        }
        Some(MainCoder::Lzma2 { .. }) => Some(SetupWork::Lzma2Decoder),
        Some(MainCoder::Copy | MainCoder::Ppmd { .. }) | None => None,
    }
}

fn main_coder<'o>(
    source: &CoderSource,
    decoder_memory: &DecoderMemory,
) -> Result<Coder<'o>, Ending> {
    let window = source.history_window(decoder_memory);
    let history = match source.history {
        CoderHistory::ReadBackFromTheFolder => DecoderMemory::of_its_own(window),
        CoderHistory::HeldInMemory => decoder_memory.clone(),
    };
    match source.main {
        Some(MainCoder::Copy) if source.packed.length == source.length => Ok(Coder::Copy),
        Some(MainCoder::Copy) | None => Err(Ending::Failed),
        Some(MainCoder::Lzma {
            properties,
            dictionary,
        }) => {
            let properties = LzmaProperties::read(properties, dictionary).ok_or(Ending::Failed)?;
            let tables_charged = decoder_memory
                .charged(properties.probability_bytes())
                .map_err(|_| Ending::HistoryOutgrown)?;
            let bounds = LzmaBounds {
                most_output: window,
                history,
            };
            LzmaDecoder::new(properties, bounds)
                .map(|decoder| Coder::Lzma {
                    decoder: Box::new(decoder),
                    _tables_charged: tables_charged,
                })
                .map_err(|_| Ending::HistoryOutgrown)
        }
        Some(MainCoder::Lzma2 { dictionary }) => Lzma2Decoder::new(dictionary, history)
            .map(|decoder| Coder::Lzma2(Box::new(decoder)))
            .map_err(|_| Ending::HistoryOutgrown),
        Some(MainCoder::Ppmd { order, memory }) => Ok(Coder::PpmdUnstarted { order, memory }),
    }
}

const fn lzma_step(stop: LzmaStop) -> Decompressed {
    match stop {
        LzmaStop::OutputFull => Decompressed::Going,
        LzmaStop::OutputFullInsideAMatch => Decompressed::GoingInsideAMatch,
        LzmaStop::InputShort => Decompressed::InputShort,
        LzmaStop::EndMarker => Decompressed::StreamEnded,
        LzmaStop::EndMarkerUnfinished | LzmaStop::Corrupt => Decompressed::Failed,
        LzmaStop::HistoryOutgrown => Decompressed::HistoryOutgrown,
    }
}

const fn lzma2_step(stop: Lzma2Stop) -> Decompressed {
    match stop {
        Lzma2Stop::OutputFull => Decompressed::Going,
        Lzma2Stop::InputShort => Decompressed::InputShort,
        Lzma2Stop::Ended => Decompressed::StreamEnded,
        Lzma2Stop::Corrupt => Decompressed::Failed,
        Lzma2Stop::HistoryOutgrown => Decompressed::HistoryOutgrown,
    }
}

impl Pull for CoderBytes<'_> {
    fn pull(&mut self, into: &mut Vec<u8>) -> Result<bool, InputError> {
        self.pull_reading_back(into, None)
    }
}

impl CoderBytes<'_> {
    pub fn pull_reading_back(
        &mut self,
        into: &mut Vec<u8>,
        kept: Option<&dyn OutputSoFar>,
    ) -> Result<bool, InputError> {
        if self.finished() {
            return Ok(false);
        }
        let mut piece = Vec::new();
        while piece.is_empty() && self.decoded < self.length && !self.finished() {
            self.next_decoded(&mut piece, kept)?;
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
        if let Some(FilterUndone::SequentialBranches(checkpoints)) = &mut self.undone {
            let settled = into.get(before..).unwrap_or_default();
            checkpoints.observe(settled);
            self.archive
                .work()
                .charge_bytes_within_the_budget(ByteWork::ConvertedAgain, settled.length())?;
        }
        let made = into.len().saturating_sub(before);
        Ok(made > 0 || !self.finished())
    }
}
