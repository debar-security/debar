use debar_matching::{ByteWork, SetupWork, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes as _};
use lzma_rust2::FilterConfig;
use lzma_rust2::filter::StreamFilter;

use crate::byte_store::Production;
use crate::byte_stream::ByteStream;
use crate::compressed_bits::CompressedBytes;
use crate::decoded_child::{DamagedContent, DecodedStream};
use crate::filter_chain::FilterChain;
use crate::lzma_decoder::{EarlierOutput, EarlierRead, LONGEST_EARLIER_READ};
use crate::lzma_history::{OutputKept, RECENT_OUTPUT_BYTES};
use crate::lzma2_decoder::{Lzma2Decoder, Lzma2Stop, lzma2_dictionary};
use crate::object::Object;
use crate::xz::block_check::{BlockCheck, CheckKind};
use crate::xz::branch_checkpoints::{
    BranchCheckpoints, CHECKPOINT_SPACING, SequentialBranches, SequentialConversion,
    X86_BRANCH_BYTES,
};
use crate::xz::branch_conversion::{BUNDLE_BYTES, BranchesConverted, LocalBranches};
use crate::xz::headers::{
    BlockHeader, BlocksSummary, FilterFlags, FoundAt, IndexRecord, NextInStream, Read, StreamFlags,
    read_block_header_or_index, read_index, read_stream_footer, read_stream_header,
};

const MEBIBYTE: u64 = 1024 * 1024;
const INPUT_CALL_BYTES: u64 = 256 * 1024;
const LARGEST_DICTIONARY: u64 = 1024 * MEBIBYTE;
const LZMA2_FILTER_ID: u64 = 0x21;
const STREAM_PADDING_BYTES: usize = 4;
const LARGEST_DELTA_DISTANCE: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PreFilter {
    Delta,
    X86,
    PowerPc,
    Ia64,
    Arm,
    ArmThumb,
    Sparc,
}

const PRE_FILTERS: [(u64, PreFilter); 7] = [
    (0x03, PreFilter::Delta),
    (0x04, PreFilter::X86),
    (0x05, PreFilter::PowerPc),
    (0x06, PreFilter::Ia64),
    (0x07, PreFilter::Arm),
    (0x08, PreFilter::ArmThumb),
    (0x09, PreFilter::Sparc),
];

pub struct Unpacked<'o> {
    input: CompressedBytes<'o>,
    length: u64,
    largest_history: u64,
    phase: Phase,
    last_block_ended_in_call: Option<u64>,
    ending: Ending,
    decoded: Vec<u8>,
    handed_out: u64,
    work: WorkMeter,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ending {
    Going,
    Whole,
    HistoryOutgrown,
    Damaged { at: u64, content: DamagedContent },
}

enum Phase {
    StreamHeader,
    BlockOrIndex(Stream),
    BlockData(Stream, Box<Block>),
    BlockEnd(Stream, Box<Block>),
    StreamPadding,
    Ended,
}

struct Stream {
    flags: StreamFlags,
    blocks: BlocksSummary,
}

struct Block {
    header_length: u64,
    starts_at: u64,
    history: BlockHistory,
    decoder: Lzma2Decoder,
    compressed: u64,
    filters: FilterChain,
    settled: Vec<u8>,
    handed_out: usize,
    check: BlockCheck,
    uncompressed: u64,
    lzma2_ended: bool,
    history_outgrown: bool,
}

#[derive(Debug)]
enum BlockHistory {
    ReadBackFromTheKeptContent(FilterUndone),
    HeldInMemory,
}

#[derive(Debug)]
enum FilterUndone {
    NoFilter,
    Delta(usize),
    Branches(BranchesConverted),
    SequentialBranches(BranchCheckpoints),
}

struct BlockContentKept<'p> {
    kept: OutputKept<'p>,
    filter: &'p FilterUndone,
}

enum Made {
    Bytes(usize),
    Nothing,
    Ended,
}

impl<'o> ByteStream<'o> for Unpacked<'o> {
    fn from_the_start(source: &Object<'o>, largest_history: u64) -> Self {
        Self {
            input: CompressedBytes::new(source.clone()),
            length: source.length(),
            largest_history,
            phase: Phase::StreamHeader,
            last_block_ended_in_call: None,
            ending: Ending::Going,
            decoded: Vec::new(),
            handed_out: 0,
            work: source.work(),
        }
    }

    fn next_bytes(
        &mut self,
        into: &mut [u8],
        kept_so_far: &dyn Production,
    ) -> Result<usize, InputError> {
        let mut written = 0usize;
        while written < into.len() {
            let rest = into.get_mut(written..).unwrap_or_default();
            match self.step(rest, kept_so_far)? {
                Made::Bytes(made) => written = written.saturating_add(made),
                Made::Nothing => {}
                Made::Ended => break,
            }
        }
        Ok(written)
    }
}

impl<'o> DecodedStream<'o> for Unpacked<'o> {
    const LIMITS_CHECKED_EVERY: u64 = MEBIBYTE;

    fn damaged_at(&self) -> Option<u64> {
        match self.ending {
            Ending::Damaged { at, .. } => Some(at),
            Ending::Going | Ending::Whole | Ending::HistoryOutgrown => None,
        }
    }

    fn damaged_content(&self) -> DamagedContent {
        match self.ending {
            Ending::Damaged { content, .. } => content,
            Ending::Going | Ending::Whole | Ending::HistoryOutgrown => {
                DamagedContent::ScannedUpToTheDamage
            }
        }
    }

    fn history_outgrown(&self) -> bool {
        self.ending == Ending::HistoryOutgrown
    }
}

impl Unpacked<'_> {
    fn step(&mut self, into: &mut [u8], kept_so_far: &dyn Production) -> Result<Made, InputError> {
        let at = self.input.taken();
        let phase = std::mem::replace(&mut self.phase, Phase::Ended);
        self.phase = match phase {
            Phase::Ended => return Ok(Made::Ended),
            Phase::StreamHeader => match read_stream_header(&mut self.input)? {
                Read::Found(flags) => Phase::BlockOrIndex(Stream {
                    flags,
                    blocks: BlocksSummary::default(),
                }),
                Read::Damaged(found) => self.damaged(at, found),
                Read::InputEnded => self.input_ended(at),
            },
            Phase::BlockOrIndex(stream) => self.block_or_index(stream)?,
            Phase::BlockData(stream, block) => {
                let (made, phase) = self.decode(stream, block, into, kept_so_far)?;
                self.phase = phase;
                return Ok(made);
            }
            Phase::BlockEnd(mut stream, block) => {
                match self.block_end(stream.flags.check, *block)? {
                    Read::Found(record) => {
                        stream.blocks.add(record);
                        Phase::BlockOrIndex(stream)
                    }
                    Read::Damaged(found) => self.damaged(at, found),
                    Read::InputEnded => self.input_ended(at),
                }
            }
            Phase::StreamPadding => self.stream_padding()?,
        };
        Ok(Made::Nothing)
    }

    fn block_or_index(&mut self, stream: Stream) -> Result<Phase, InputError> {
        let at = self.input.taken();
        Ok(match read_block_header_or_index(&mut self.input)? {
            Read::Found(NextInStream::Block(header)) => {
                self.work
                    .charge_setup_within_the_budget(SetupWork::XzBlock)?;
                match block(
                    &header,
                    stream.flags.check,
                    self.largest_history,
                    self.handed_out,
                ) {
                    Ok(block) => {
                        self.last_block_ended_in_call = None;
                        Phase::BlockData(stream, Box::new(block))
                    }
                    Err(BlockRefused::Unreadable) => self.damaged(at, FoundAt::TheNextByte),
                    Err(BlockRefused::HistoryNotAllocated) => {
                        self.ending = Ending::HistoryOutgrown;
                        Phase::Ended
                    }
                }
            }
            Read::Found(NextInStream::Index) => self.index_and_footer(&stream)?,
            Read::Damaged(found) => self.damaged(at, found),
            Read::InputEnded => self.input_ended(at),
        })
    }

    fn decode(
        &mut self,
        stream: Stream,
        mut block: Box<Block>,
        into: &mut [u8],
        kept_so_far: &dyn Production,
    ) -> Result<(Made, Phase), InputError> {
        if block.handed_out < block.settled.len() {
            let handed = block.hand_out(into);
            let handed = u64::try_from(handed).unwrap_or(u64::MAX);
            self.work
                .charge_bytes_within_the_budget(ByteWork::Decoded, handed)?;
            self.handed_out = self.handed_out.saturating_add(handed);
            let handed = usize::try_from(handed).unwrap_or(usize::MAX);
            return Ok((Made::Bytes(handed), Phase::BlockData(stream, block)));
        }
        block.settled.clear();
        block.handed_out = 0;
        if block.history_outgrown {
            self.ending = Ending::HistoryOutgrown;
            return Ok((Made::Ended, Phase::Ended));
        }
        if block.lzma2_ended {
            return Ok((Made::Nothing, Phase::BlockEnd(stream, block)));
        }
        let at = self.input.taken();
        let input = self.input.unused()?;
        if input.is_empty() {
            return Ok((Made::Nothing, self.input_ended(at)));
        }
        self.decoded.clear();
        let step = match &block.history {
            BlockHistory::ReadBackFromTheKeptContent(filter) => block.decoder.decode_reading_back(
                input,
                &mut self.decoded,
                into.len(),
                &mut BlockContentKept {
                    kept: OutputKept {
                        kept_so_far,
                        output_starts_at: block.starts_at,
                        work: &self.work,
                    },
                    filter,
                },
            )?,
            BlockHistory::HeldInMemory => {
                block.decoder.decode(input, &mut self.decoded, into.len())
            }
        };
        for _ in 0..step.chunks_begun {
            self.work
                .charge_setup_within_the_budget(SetupWork::Lzma2Chunk)?;
        }
        let damaged = match step.stop {
            Lzma2Stop::Corrupt => true,
            Lzma2Stop::OutputFull | Lzma2Stop::InputShort => {
                step.consumed == 0 && self.decoded.is_empty()
            }
            Lzma2Stop::Ended | Lzma2Stop::HistoryOutgrown => false,
        };
        if damaged {
            return Ok((Made::Nothing, self.damaged(at, FoundAt::TheLastByteRead)));
        }
        self.input.consume(step.consumed);
        block.compressed = block
            .compressed
            .saturating_add(u64::try_from(step.consumed).unwrap_or(u64::MAX));
        let mut observed = block.filter(&self.decoded);
        if step.stop == Lzma2Stop::Ended {
            observed = observed.saturating_add(block.finish_filtering());
            self.last_block_ended_in_call = Some(call_of(self.input.taken().saturating_sub(1)));
        } else if step.stop == Lzma2Stop::HistoryOutgrown {
            observed = observed.saturating_add(block.finish_filtering());
            block.history_outgrown = true;
        }
        self.work.charge_bytes_within_the_budget(
            ByteWork::ConvertedAgain,
            u64::try_from(observed).unwrap_or(u64::MAX),
        )?;
        Ok((Made::Nothing, Phase::BlockData(stream, block)))
    }

    fn block_end(
        &mut self,
        check: CheckKind,
        block: Block,
    ) -> Result<Read<IndexRecord>, InputError> {
        let compressed = block.compressed;
        for _ in 0..compressed.wrapping_neg() % 4 {
            match self.input.next_byte()? {
                Some(0) => {}
                Some(_) => return Ok(Read::Damaged(FoundAt::TheLastByteRead)),
                None => return Ok(Read::InputEnded),
            }
        }
        let mut stored = vec![0u8; check.length()];
        for slot in &mut stored {
            let Some(byte) = self.input.next_byte()? else {
                return Ok(Read::InputEnded);
            };
            *slot = byte;
        }
        if !block.check.holds(&stored) {
            return Ok(Read::Damaged(FoundAt::TheNextByte));
        }
        Ok(Read::Found(IndexRecord {
            unpadded_size: block
                .header_length
                .saturating_add(compressed)
                .saturating_add(u64::try_from(stored.len()).unwrap_or(u64::MAX)),
            uncompressed_size: block.uncompressed,
        }))
    }

    fn index_and_footer(&mut self, stream: &Stream) -> Result<Phase, InputError> {
        let at = self.input.taken();
        let index = match read_index(&mut self.input)? {
            Read::Found(index) if index.blocks.matches(&stream.blocks) => index,
            Read::Found(index) => return Ok(self.damaged_found_in(at, Some(index.records_end))),
            Read::Damaged(found) => return Ok(self.damaged(at, found)),
            Read::InputEnded => return Ok(self.input_ended(at)),
        };
        let footer_at = self.input.taken();
        Ok(
            match read_stream_footer(&mut self.input, stream.flags, index.length)? {
                Read::Found(()) => Phase::StreamPadding,
                Read::Damaged(found) => self.damaged(footer_at, found),
                Read::InputEnded => self.input_ended(footer_at),
            },
        )
    }

    fn stream_padding(&mut self) -> Result<Phase, InputError> {
        loop {
            let at = self.input.taken();
            let first = self.input.unused()?.first().copied();
            if at.is_multiple_of(INPUT_CALL_BYTES) || first.is_none() {
                self.ending = Ending::Whole;
                return Ok(Phase::Ended);
            }
            if first != Some(0) {
                return Ok(Phase::StreamHeader);
            }
            for _ in 0..STREAM_PADDING_BYTES {
                match self.input.next_byte()? {
                    Some(0) => {}
                    Some(_) => return Ok(self.damaged(at, FoundAt::TheLastByteRead)),
                    None => return Ok(self.input_ended(at)),
                }
            }
        }
    }

    fn damaged(&mut self, at: u64, found: FoundAt) -> Phase {
        let taken = self.input.taken();
        let finding_byte = match found {
            FoundAt::TheLastByteRead => Some(taken.saturating_sub(1)),
            FoundAt::TheNextByte => (taken < self.length).then_some(taken),
        };
        self.damaged_found_in(at, finding_byte)
    }

    fn damaged_found_in(&mut self, at: u64, finding_byte: Option<u64>) -> Phase {
        let found_in = finding_byte.map(call_of);
        let content = if found_in.is_some() && self.last_block_ended_in_call == found_in {
            DamagedContent::ScannedUpToTheDamage
        } else {
            DamagedContent::NotScanned
        };
        self.ending = Ending::Damaged { at, content };
        Phase::Ended
    }

    fn input_ended(&mut self, at: u64) -> Phase {
        self.ending = Ending::Damaged {
            at,
            content: DamagedContent::NotScanned,
        };
        Phase::Ended
    }
}

impl Block {
    fn hand_out(&mut self, into: &mut [u8]) -> usize {
        let waiting = self.settled.get(self.handed_out..).unwrap_or_default();
        let count = waiting.len().min(into.len());
        let (Some(to), Some(from)) = (into.get_mut(..count), waiting.get(..count)) else {
            return 0;
        };
        to.copy_from_slice(from);
        self.check.update(from);
        self.handed_out = self.handed_out.saturating_add(count);
        self.uncompressed = self
            .uncompressed
            .saturating_add(u64::try_from(count).unwrap_or(u64::MAX));
        count
    }

    fn filter(&mut self, decoded: &[u8]) -> usize {
        let before = self.settled.len();
        self.filters.push(decoded, &mut self.settled);
        self.observe_settled_from(before)
    }

    fn finish_filtering(&mut self) -> usize {
        let before = self.settled.len();
        self.filters.finish(&mut self.settled);
        self.lzma2_ended = true;
        self.observe_settled_from(before)
    }

    fn observe_settled_from(&mut self, before: usize) -> usize {
        let BlockHistory::ReadBackFromTheKeptContent(FilterUndone::SequentialBranches(checkpoints)) =
            &mut self.history
        else {
            return 0;
        };
        let settled = self.settled.get(before..).unwrap_or_default();
        checkpoints.observe(settled);
        settled.len()
    }
}

const fn call_of(offset: u64) -> u64 {
    offset / INPUT_CALL_BYTES
}

enum BlockRefused {
    Unreadable,
    HistoryNotAllocated,
}

fn block(
    header: &BlockHeader,
    check: CheckKind,
    largest_history: u64,
    starts_at: u64,
) -> Result<Block, BlockRefused> {
    let (dictionary, filters, history) = block_settings(header).ok_or(BlockRefused::Unreadable)?;
    let history_held = match history {
        BlockHistory::ReadBackFromTheKeptContent(_) => RECENT_OUTPUT_BYTES,
        BlockHistory::HeldInMemory => largest_history,
    };
    Ok(Block {
        header_length: header.length,
        starts_at,
        history,
        decoder: Lzma2Decoder::new(dictionary, history_held)
            .map_err(|_| BlockRefused::HistoryNotAllocated)?,
        compressed: 0,
        filters: FilterChain::decoding_in_order(filters),
        settled: Vec::new(),
        handed_out: 0,
        check: BlockCheck::new(check),
        uncompressed: 0,
        lzma2_ended: false,
        history_outgrown: false,
    })
}

fn block_settings(header: &BlockHeader) -> Option<(u32, Vec<StreamFilter>, BlockHistory)> {
    let (lzma2, pre_filters) = header.filters.split_last()?;
    if lzma2.id != LZMA2_FILTER_ID {
        return None;
    }
    let [dictionary_property] = lzma2.properties.as_slice() else {
        return None;
    };
    let dictionary = dictionary_size(*dictionary_property)?;
    let filters = pre_filters
        .iter()
        .rev()
        .map(|flags| pre_filter(flags).and_then(|config| StreamFilter::new(&config).ok()))
        .collect::<Option<Vec<StreamFilter>>>()?;
    Some((dictionary, filters, history_of(pre_filters, dictionary)?))
}

fn history_of(pre_filters: &[FilterFlags], dictionary: u32) -> Option<BlockHistory> {
    let [only] = pre_filters else {
        return Some(match pre_filters {
            [] => BlockHistory::ReadBackFromTheKeptContent(FilterUndone::NoFilter),
            _ => BlockHistory::HeldInMemory,
        });
    };
    let local_branches = match kind_of(only)? {
        PreFilter::Delta => {
            return Some(BlockHistory::ReadBackFromTheKeptContent(
                FilterUndone::Delta(delta_distance(only)?),
            ));
        }
        PreFilter::X86 => return sequential(SequentialBranches::X86, only, dictionary),
        PreFilter::ArmThumb => return sequential(SequentialBranches::ArmThumb, only, dictionary),
        PreFilter::PowerPc => LocalBranches::PowerPc,
        PreFilter::Arm => LocalBranches::Arm,
        PreFilter::Sparc => LocalBranches::Sparc,
        PreFilter::Ia64 => LocalBranches::Ia64,
    };
    Some(BlockHistory::ReadBackFromTheKeptContent(
        FilterUndone::Branches(BranchesConverted {
            branches: local_branches,
            start: branches_start(only)?,
        }),
    ))
}

fn sequential(
    branches: SequentialBranches,
    flags: &FilterFlags,
    dictionary: u32,
) -> Option<BlockHistory> {
    let conversion = SequentialConversion {
        branches,
        start: branches_start(flags)?,
    };
    Some(BlockHistory::ReadBackFromTheKeptContent(
        FilterUndone::SequentialBranches(BranchCheckpoints::new(conversion, dictionary)),
    ))
}

fn branches_start(flags: &FilterFlags) -> Option<u32> {
    match flags.properties.as_slice() {
        [] => Some(0),
        [a, b, c, d] => Some(u32::from_le_bytes([*a, *b, *c, *d])),
        _ => None,
    }
}

fn kind_of(flags: &FilterFlags) -> Option<PreFilter> {
    PRE_FILTERS
        .iter()
        .find(|(id, _)| *id == flags.id)
        .map(|(_, kind)| *kind)
}

fn delta_distance(flags: &FilterFlags) -> Option<usize> {
    let [distance_less_one] = flags.properties.as_slice() else {
        return None;
    };
    usize::from(*distance_less_one).checked_add(1)
}

impl EarlierOutput for BlockContentKept<'_> {
    type Error = InputError;

    fn read(&mut self, position: u64, into: &mut [u8]) -> Result<EarlierRead, InputError> {
        match self.filter {
            FilterUndone::NoFilter => self.kept.read(position, into),
            FilterUndone::Delta(distance) => self.read_undoing_the_delta(position, *distance, into),
            FilterUndone::Branches(converted) => {
                self.read_converting_the_branches_back(position, *converted, into)
            }
            FilterUndone::SequentialBranches(checkpoints) => {
                self.read_converting_back_from_a_checkpoint(position, checkpoints, into)
            }
        }
    }
}

impl BlockContentKept<'_> {
    fn read_converting_back_from_a_checkpoint(
        &mut self,
        position: u64,
        checkpoints: &BranchCheckpoints,
        into: &mut [u8],
    ) -> Result<EarlierRead, InputError> {
        let Some(from) = checkpoints.resume_point_before(position) else {
            return Ok(EarlierRead::NotKept);
        };
        let lookahead = u64::try_from(X86_BRANCH_BYTES.saturating_sub(1)).unwrap_or(u64::MAX);
        let end = u64::try_from(into.len())
            .ok()
            .and_then(|length| position.checked_add(length))
            .and_then(|end| end.checked_add(lookahead));
        let mut kept = [0u8; CHECKPOINT_SPACING + 2 * X86_BRANCH_BYTES + LONGEST_EARLIER_READ];
        let Some(kept) = end
            .and_then(|end| end.checked_sub(from.at()))
            .and_then(|length| usize::try_from(length).ok())
            .and_then(|length| kept.get_mut(..length))
        else {
            return Ok(EarlierRead::NotKept);
        };
        if self.kept.read(from.at(), kept)? == EarlierRead::NotKept {
            return Ok(EarlierRead::NotKept);
        }
        let converted = u64::try_from(kept.len()).unwrap_or(u64::MAX);
        self.kept
            .work
            .charge_bytes_within_the_budget(ByteWork::ConvertedAgain, converted)?;
        checkpoints.convert_back(from, kept);
        let Some(wanted) = usize::try_from(position.saturating_sub(from.at()))
            .ok()
            .and_then(|skipped| {
                skipped
                    .checked_add(into.len())
                    .and_then(|end| kept.get(skipped..end))
            })
        else {
            return Ok(EarlierRead::NotKept);
        };
        into.copy_from_slice(wanted);
        Ok(EarlierRead::Read)
    }

    fn read_converting_the_branches_back(
        &mut self,
        position: u64,
        converted: BranchesConverted,
        into: &mut [u8],
    ) -> Result<EarlierRead, InputError> {
        let unit = u64::try_from(converted.branches.unit_bytes()).unwrap_or(u64::MAX);
        let first_unit_at = position
            .checked_div(unit)
            .and_then(|units| units.checked_mul(unit))
            .unwrap_or(position);
        let end = u64::try_from(into.len())
            .ok()
            .and_then(|length| position.checked_add(length))
            .and_then(|end| end.checked_next_multiple_of(unit));
        let mut kept = [0u8; LONGEST_EARLIER_READ + 2 * BUNDLE_BYTES];
        let Some(kept) = end
            .and_then(|end| end.checked_sub(first_unit_at))
            .and_then(|length| usize::try_from(length).ok())
            .and_then(|length| kept.get_mut(..length))
        else {
            return Ok(EarlierRead::NotKept);
        };
        if self.kept.read(first_unit_at, kept)? == EarlierRead::NotKept {
            return Ok(EarlierRead::NotKept);
        }
        converted.convert_back(first_unit_at, kept);
        let Some(wanted) = usize::try_from(position.saturating_sub(first_unit_at))
            .ok()
            .and_then(|skipped| {
                skipped
                    .checked_add(into.len())
                    .and_then(|end| kept.get(skipped..end))
            })
        else {
            return Ok(EarlierRead::NotKept);
        };
        into.copy_from_slice(wanted);
        Ok(EarlierRead::Read)
    }

    fn read_undoing_the_delta(
        &mut self,
        position: u64,
        distance: usize,
        into: &mut [u8],
    ) -> Result<EarlierRead, InputError> {
        let before = usize::try_from(position)
            .unwrap_or(usize::MAX)
            .min(distance);
        let mut kept = [0u8; LARGEST_DELTA_DISTANCE + LONGEST_EARLIER_READ];
        let Some(kept) = before
            .checked_add(into.len())
            .and_then(|length| kept.get_mut(..length))
        else {
            return Ok(EarlierRead::NotKept);
        };
        let from = position.saturating_sub(u64::try_from(before).unwrap_or(u64::MAX));
        if self.kept.read(from, kept)? == EarlierRead::NotKept {
            return Ok(EarlierRead::NotKept);
        }
        for (index, slot) in into.iter_mut().enumerate() {
            let at_in_kept = before.saturating_add(index);
            let content = kept.get(at_in_kept).copied().unwrap_or(0);
            let added = at_in_kept
                .checked_sub(distance)
                .and_then(|earlier| kept.get(earlier))
                .copied()
                .unwrap_or(0);
            *slot = content.wrapping_sub(added);
        }
        Ok(EarlierRead::Read)
    }
}

fn dictionary_size(property: u8) -> Option<u32> {
    lzma2_dictionary(property).filter(|size| u64::from(*size) <= LARGEST_DICTIONARY)
}

fn pre_filter(flags: &FilterFlags) -> Option<FilterConfig> {
    let kind = kind_of(flags)?;
    let (branches, alignment): (fn(u32) -> FilterConfig, u32) = match kind {
        PreFilter::Delta => return delta(flags),
        PreFilter::X86 => (FilterConfig::new_bcj_x86, 1),
        PreFilter::ArmThumb => (FilterConfig::new_bcj_arm_thumb, 2),
        PreFilter::PowerPc => (FilterConfig::new_bcj_ppc, 4),
        PreFilter::Arm => (FilterConfig::new_bcj_arm, 4),
        PreFilter::Sparc => (FilterConfig::new_bcj_sparc, 4),
        PreFilter::Ia64 => (FilterConfig::new_bcj_ia64, 16),
    };
    let start = branches_start(flags)?;
    start.is_multiple_of(alignment).then(|| branches(start))
}

fn delta(flags: &FilterFlags) -> Option<FilterConfig> {
    let distance = u32::try_from(delta_distance(flags)?).ok()?;
    Some(FilterConfig::new_delta(distance))
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]

    use debar_matching::WorkMeter;
    use lzma_rust2::FilterConfig;
    use lzma_rust2::filter::StreamFilter;

    use super::{BlockContentKept, FilterUndone};
    use crate::byte_store::{ProducedInMemory, Production as _};
    use crate::lzma_decoder::{EarlierOutput as _, EarlierRead};
    use crate::lzma_history::OutputKept;
    use crate::xz::branch_conversion::{BranchesConverted, LocalBranches};

    #[test]
    fn delta_filtered_content_is_read_back_as_the_lzma2_output_it_was_filtered_from() {
        let distance = 7;
        let before_the_block = b"an earlier block".to_vec();
        let lzma2_output: Vec<u8> = (0..5000u32)
            .map(|at| u8::try_from(at * 31 % 251).unwrap())
            .collect();
        let mut filtered = lzma2_output.clone();
        for at in distance..filtered.len() {
            filtered[at] = filtered[at].wrapping_add(filtered[at - distance]);
        }
        let mut kept_so_far = ProducedInMemory::default();
        kept_so_far.write(&before_the_block).unwrap();
        kept_so_far.write(&filtered).unwrap();
        let work = WorkMeter::unlimited();
        let mut kept = BlockContentKept {
            kept: OutputKept {
                kept_so_far: &kept_so_far,
                output_starts_at: u64::try_from(before_the_block.len()).unwrap(),
                work: &work,
            },
            filter: &FilterUndone::Delta(distance),
        };
        for (position, length) in [(0, 3), (0, 20), (4, 10), (7, 1), (1000, 274), (4726, 274)] {
            let mut read = vec![0; length];
            assert_eq!(
                kept.read(u64::try_from(position).unwrap(), &mut read)
                    .unwrap(),
                EarlierRead::Read
            );
            assert_eq!(
                read,
                lzma2_output[position..position + length],
                "at {position}"
            );
        }
    }

    #[test]
    fn branch_converted_content_is_read_back_as_the_lzma2_output_it_was_converted_from() {
        let start = 0x0004_0000;
        let before_the_block = b"an earlier block".to_vec();
        let lzma2_output: Vec<u8> = (0..5003u32)
            .map(|at| {
                if at % 4 == 3 && at % 12 != 3 {
                    0xEB
                } else {
                    u8::try_from(at * 37 % 251).unwrap()
                }
            })
            .collect();
        let mut kept_content = lzma2_output.clone();
        let mut filter = StreamFilter::new(&FilterConfig::new_bcj_arm(start)).unwrap();
        filter.decode(&mut kept_content);
        assert_ne!(kept_content, lzma2_output);
        let mut kept_so_far = ProducedInMemory::default();
        kept_so_far.write(&before_the_block).unwrap();
        kept_so_far.write(&kept_content).unwrap();
        let work = WorkMeter::unlimited();
        let mut kept = BlockContentKept {
            kept: OutputKept {
                kept_so_far: &kept_so_far,
                output_starts_at: u64::try_from(before_the_block.len()).unwrap(),
                work: &work,
            },
            filter: &FilterUndone::Branches(BranchesConverted {
                branches: LocalBranches::Arm,
                start,
            }),
        };
        for (position, length) in [(0, 3), (1, 20), (6, 274), (1001, 274), (4725, 274)] {
            let mut read = vec![0; length];
            assert_eq!(
                kept.read(u64::try_from(position).unwrap(), &mut read)
                    .unwrap(),
                EarlierRead::Read
            );
            assert_eq!(
                read,
                lzma2_output[position..position + length],
                "at {position}"
            );
        }
    }
}
