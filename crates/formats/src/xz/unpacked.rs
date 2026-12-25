use std::rc::Rc;

use debar_matching::{ByteWork, SetupWork, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};
use lzma_rust2::FilterConfig;
use lzma_rust2::filter::StreamFilter;

use crate::branch_checkpoints::{BranchCheckpoints, SequentialBranches, SequentialConversion};
use crate::branch_conversion::{BranchesConverted, LocalBranches};
use crate::byte_store::{Production, StoreError, StoreFault};
use crate::byte_stream::ByteStream;
use crate::compressed_bits::CompressedBytes;
use crate::decoded_child::{DamagedContent, DecodedStream};
use crate::decoder_history::DecoderMemory;
use crate::decoding::{Decoding, Filled};
use crate::filter_chain::FilterChain;
use crate::filtered_history::{FilterUndone, FilteredOutputKept};
use crate::lzma_history::{OutputKept, RECENT_OUTPUT_BYTES};
use crate::lzma2_decoder::{Lzma2Decoder, Lzma2Stop, lzma2_dictionary};
use crate::object::Object;
use crate::xz::block_check::{BlockCheck, CheckKind};
use crate::xz::headers::{
    BlockHeader, BlocksSummary, FilterFlags, FoundAt, IndexRecord, NextInStream, Read,
    STREAM_MAGIC, StreamFlags, read_block_header_or_index, read_index, read_stream_footer,
    read_stream_header,
};

const MEBIBYTE: u64 = 1024 * 1024;
const INPUT_CALL_BYTES: u64 = 256 * 1024;
const LARGEST_DICTIONARY: u64 = 1024 * MEBIBYTE;
const LZMA2_FILTER_ID: u64 = 0x21;
const STREAM_PADDING_BYTES: usize = 4;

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
    decoder_memory: DecoderMemory,
    history_kept: HistoryKept,
    streams_read: StreamsRead,
    phase: Phase,
    last_block_ended_in_call: Option<u64>,
    ending: Ending,
    a_whole_stream_was_read: bool,
    follows_a_whole_stream: bool,
    ended_before: Option<u64>,
    decoded: Vec<u8>,
    handed_out: u64,
    entropy_coded: u64,
    work: WorkMeter,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HistoryKept {
    WithTheContent,
    InMemory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamsRead {
    AsFarAsTheReferenceReads,
    All,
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
    cut_short: Option<CutShort>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CutShort {
    HistoryOutgrown,
    Damaged { at: u64 },
    InputEnded { at: u64 },
}

#[derive(Debug)]
enum BlockHistory {
    ReadBackFromTheKeptContent(FilterUndone),
    HeldInMemory,
}

enum Made {
    Bytes(usize),
    Nothing,
    Ended,
}

impl<'o> ByteStream<'o> for Unpacked<'o> {
    fn from_the_start(source: &Object<'o>, decoder_memory: DecoderMemory) -> Self {
        Self {
            input: CompressedBytes::new(source.clone()),
            length: source.length(),
            decoder_memory,
            history_kept: HistoryKept::WithTheContent,
            streams_read: StreamsRead::AsFarAsTheReferenceReads,
            phase: Phase::StreamHeader,
            last_block_ended_in_call: None,
            ending: Ending::Going,
            a_whole_stream_was_read: false,
            follows_a_whole_stream: false,
            ended_before: None,
            decoded: Vec::new(),
            handed_out: 0,
            entropy_coded: 0,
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

    fn read_to(&self) -> u64 {
        self.input.taken()
    }

    fn damaged_content(&self) -> DamagedContent {
        match self.ending {
            Ending::Damaged { content, .. } => content,
            Ending::Going | Ending::Whole | Ending::HistoryOutgrown => {
                DamagedContent::ScannedUpToTheDamage
            }
        }
    }

    fn what_is_damaged_follows_it(&self) -> bool {
        self.follows_a_whole_stream
    }

    fn history_outgrown(&self) -> bool {
        self.ending == Ending::HistoryOutgrown
    }

    fn ended_before(&self) -> Option<u64> {
        self.ended_before
    }

    fn a_later_stream_starts_with() -> Option<&'static [u8]> {
        Some(&STREAM_MAGIC)
    }

    fn reading_every_stream(source: &Object<'o>, decoder_memory: DecoderMemory) -> Self {
        Self {
            streams_read: StreamsRead::All,
            ..Self::from_the_start(source, decoder_memory)
        }
    }
}

struct NothingKept;

impl Production for NothingKept {
    fn write(&mut self, _: &[u8]) -> Result<(), StoreError> {
        Ok(())
    }

    fn length(&self) -> u64 {
        0
    }

    fn read_back(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        Err(InputError::BeyondTheEnd {
            offset,
            wanted: into.length(),
            length: 0,
        })
    }

    fn kept_whole(&self) -> Result<(), &StoreFault> {
        Ok(())
    }

    fn finished(self: Box<Self>) -> Rc<dyn ObjectBytes> {
        Rc::new(NothingKept)
    }
}

impl ObjectBytes for NothingKept {
    fn length(&self) -> u64 {
        0
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.read_back(offset, into)
    }
}

impl<'o> Unpacked<'o> {
    pub fn holding_its_history(source: &Object<'o>, decoder_memory: DecoderMemory) -> Self {
        Self {
            history_kept: HistoryKept::InMemory,
            streams_read: StreamsRead::All,
            ..Self::from_the_start(source, decoder_memory)
        }
    }

    pub const fn entropy_coded_bytes_taken(&self) -> u64 {
        self.entropy_coded
    }

    pub fn bytes_taken(&self) -> u64 {
        self.input.taken()
    }

    pub fn fill(&mut self, into: &mut [u8]) -> Result<Filled, InputError> {
        let written = self.next_bytes(into, &NothingKept)?;
        Ok(Filled {
            written,
            decoding: match self.ending {
                Ending::Going => Decoding::Going,
                Ending::Whole => Decoding::Ended,
                Ending::HistoryOutgrown | Ending::Damaged { .. } => Decoding::Failed,
            },
        })
    }
}

impl Unpacked<'_> {
    fn step(&mut self, into: &mut [u8], kept_so_far: &dyn Production) -> Result<Made, InputError> {
        let at = self.input.taken();
        let phase = std::mem::replace(&mut self.phase, Phase::Ended);
        self.phase = match phase {
            Phase::Ended => return Ok(Made::Ended),
            Phase::StreamHeader => match read_stream_header(&mut self.input)? {
                Read::Found(flags) => {
                    self.work
                        .charge_setup_within_the_budget(SetupWork::XzStream)?;
                    Phase::BlockOrIndex(Stream {
                        flags,
                        blocks: BlocksSummary::default(),
                    })
                }
                Read::Damaged(found) => {
                    self.follows_a_whole_stream = self.a_whole_stream_was_read;
                    self.damaged(at, found)
                }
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
            Phase::StreamPadding => {
                self.a_whole_stream_was_read = true;
                self.stream_padding()?
            }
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
                    self.history_kept,
                    &self.decoder_memory,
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
        if let Some(cut_short) = block.cut_short {
            return Ok((Made::Nothing, self.cut_short(cut_short)));
        }
        if block.lzma2_ended {
            return Ok((Made::Nothing, Phase::BlockEnd(stream, block)));
        }
        let at = self.input.taken();
        let input = self.input.unused()?;
        self.decoded.clear();
        if input.is_empty() {
            return self.cut_short_after_what_was_decoded(
                stream,
                block,
                CutShort::InputEnded { at },
            );
        }
        let plain_before = block.decoder.plain_bytes();
        let step = match &block.history {
            BlockHistory::ReadBackFromTheKeptContent(filter) => block.decoder.decode_reading_back(
                input,
                &mut self.decoded,
                into.len(),
                &mut FilteredOutputKept {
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
        let plain = block.decoder.plain_bytes().saturating_sub(plain_before);
        self.entropy_coded = self
            .entropy_coded
            .saturating_add(u64::try_from(step.consumed).unwrap_or(u64::MAX))
            .saturating_sub(plain);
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
            return self.cut_short_after_what_was_decoded(stream, block, CutShort::Damaged { at });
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
            block.cut_short = Some(CutShort::HistoryOutgrown);
        }
        self.work.charge_bytes_within_the_budget(
            ByteWork::ConvertedAgain,
            u64::try_from(observed).unwrap_or(u64::MAX),
        )?;
        Ok((Made::Nothing, Phase::BlockData(stream, block)))
    }

    fn cut_short_after_what_was_decoded(
        &mut self,
        stream: Stream,
        mut block: Box<Block>,
        cut_short: CutShort,
    ) -> Result<(Made, Phase), InputError> {
        if self.streams_read == StreamsRead::AsFarAsTheReferenceReads {
            return Ok((Made::Nothing, self.cut_short(cut_short)));
        }
        let observed = block.filter(&self.decoded);
        self.work.charge_bytes_within_the_budget(
            ByteWork::ConvertedAgain,
            u64::try_from(observed).unwrap_or(u64::MAX),
        )?;
        block.cut_short = Some(cut_short);
        Ok((Made::Nothing, Phase::BlockData(stream, block)))
    }

    fn cut_short(&mut self, cut_short: CutShort) -> Phase {
        match cut_short {
            CutShort::HistoryOutgrown => {
                self.ending = Ending::HistoryOutgrown;
                Phase::Ended
            }
            CutShort::Damaged { at } => self.damaged(at, FoundAt::TheLastByteRead),
            CutShort::InputEnded { at } => self.input_ended(at),
        }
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
            let the_reference_stops_here = at.is_multiple_of(INPUT_CALL_BYTES)
                && self.streams_read == StreamsRead::AsFarAsTheReferenceReads;
            if first.is_none() || the_reference_stops_here {
                self.ending = Ending::Whole;
                self.ended_before = first.map(|_| at);
                return Ok(Phase::Ended);
            }
            if first != Some(0) {
                return Ok(Phase::StreamHeader);
            }
            for _ in 0..STREAM_PADDING_BYTES {
                match self.input.next_byte()? {
                    Some(0) => {}
                    Some(_) => {
                        self.follows_a_whole_stream = true;
                        return Ok(self.damaged(at, FoundAt::TheLastByteRead));
                    }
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
    history_kept: HistoryKept,
    decoder_memory: &DecoderMemory,
    starts_at: u64,
) -> Result<Block, BlockRefused> {
    let (dictionary, filters, read_back) =
        block_settings(header).ok_or(BlockRefused::Unreadable)?;
    let history = match history_kept {
        HistoryKept::WithTheContent => read_back,
        HistoryKept::InMemory => BlockHistory::HeldInMemory,
    };
    let history_held = match history {
        BlockHistory::ReadBackFromTheKeptContent(_) => {
            DecoderMemory::of_its_own(RECENT_OUTPUT_BYTES)
        }
        BlockHistory::HeldInMemory => decoder_memory.clone(),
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
        cut_short: None,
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
    #![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

    use super::*;

    const STREAM_OF_NOTHING: &[u8] =
        b"\xfd7zXZ\0\0\x04\xe6\xd6\xb4\x46\0\0\0\0\x1c\xdf\x44\x21\x1f\xb6\xf3\x7d\x01\0\0\0\0\x04YZ";
    const LEAST_UNITS_FOR_A_STREAM: u64 = 128;

    fn units_to_read(streams: usize) -> u64 {
        let work = WorkMeter::unlimited();
        let object = Object::held(STREAM_OF_NOTHING.repeat(streams), work.clone());
        let mut unpacked =
            Unpacked::holding_its_history(&object, DecoderMemory::of_its_own(u64::MAX));
        let filled = unpacked.fill(&mut [0; 1]).unwrap();
        assert_eq!((filled.written, filled.decoding), (0, Decoding::Ended));
        work.spent()
    }

    #[test]
    fn every_stream_is_charged_though_it_holds_nothing() {
        const STREAMS: usize = 1_000;
        let more = units_to_read(STREAMS).saturating_sub(units_to_read(1));
        let streams = u64::try_from(STREAMS - 1).unwrap();
        assert!(more / streams >= LEAST_UNITS_FOR_A_STREAM, "{more}");
    }

    #[test]
    fn a_block_holding_its_history_reads_on_where_the_reference_would_stop() {
        const WHERE_THE_REFERENCE_STOPS: usize = 262_144;
        let work = WorkMeter::unlimited();
        let mut streams = STREAM_OF_NOTHING.to_vec();
        streams.resize(WHERE_THE_REFERENCE_STOPS, 0);
        streams.extend_from_slice(STREAM_OF_NOTHING);
        let length = u64::try_from(streams.len()).unwrap();
        let object = Object::held(streams, work);
        let mut unpacked =
            Unpacked::holding_its_history(&object, DecoderMemory::of_its_own(u64::MAX));

        let filled = unpacked.fill(&mut [0; 1]).unwrap();

        assert_eq!(filled.decoding, Decoding::Ended);
        assert_eq!(unpacked.bytes_taken(), length);
    }
    const HEADERS_OF_A_BLOCK_FILTERED_FOR_X86: &[u8] =
        b"\xfd7zXZ\x00\x00\x00\xff\x12\xd9A\x02\x01\x04\x00!\x01\x16\x00\x0d\x865\x1f";
    const CALLS: &[u8] =
        b"some words and a call \xe8+ 0\x00 and more words, then the start of one \xe8\x01\x02";
    const CALLS_CONVERTED: &[u8] =
        b"some words and a call \xe8\x10 0\x00 and more words, then the start of one \xe8\x01\x02";
    const MOST_BYTES_A_FILTER_KEEPS_BACK: usize = 4;

    fn stored(contents: &[u8]) -> Vec<u8> {
        let length = u16::try_from(contents.len() - 1).unwrap();
        [&[1], length.to_be_bytes().as_slice(), contents].concat()
    }

    fn decoded_by(mut unpacked: Unpacked<'_>) -> Vec<u8> {
        let mut decoded = Vec::new();
        let mut window = [0; 4096];
        loop {
            let written = unpacked.fill(&mut window).unwrap().written;
            if written == 0 {
                return decoded;
            }
            decoded.extend_from_slice(window.get(..written).unwrap());
        }
    }

    #[test]
    fn a_filtered_block_cut_short_gives_what_its_filter_had_converted() {
        let whole = [HEADERS_OF_A_BLOCK_FILTERED_FOR_X86, &stored(CALLS)].concat();
        let damaged = [whole.as_slice(), &[0x7f; 8]].concat();
        for bytes in [whole, damaged] {
            let object = Object::held(bytes, WorkMeter::unlimited());
            let memory = DecoderMemory::of_its_own(u64::MAX);
            let every = decoded_by(Unpacked::reading_every_stream(&object, memory));
            assert!(CALLS_CONVERTED.starts_with(&every), "{every:?}");
            let kept_back = CALLS_CONVERTED.len() - every.len();
            assert!(
                (1..=MOST_BYTES_A_FILTER_KEEPS_BACK).contains(&kept_back),
                "{kept_back}"
            );
        }
    }
    const A_CHUNK_DAMAGED_WITHIN: &[u8] = b"\xfd7zXZ\x00\x00\x00\xff\x12\xd9A\x02\x00!\x01\x16\x00\x00\x00t/\xe5\xa3\xe0\x02\x9d\x00X]\x006\x1aJ\x1f\x08\xa0&\x03M\x06\x9d\xfa\x02\xe1\x80\x00SM\xa5\xb7{\xb8\xde4\xbe*/1\x07\x9a;Y\xc5\xb1~\xfat=DR\xb5QH\xde`\xef\xe1\x94j/oJ:SN\x14\xc7\xdd=)\x04\x9e\x97U\xd1:\x96\xbe's\xa0\xd1\x15,\xf9\xf8\xd5\xc97\x98`1\xbd\xfcl\xcf\xd9T\x00\x00\x01l\x9e\x05\x00\x00\x00\xbfr\x8b\xe5\xa8\x00\x0a\xfc\x02\x00\x00\x00\x00\x00YZ";

    #[test]
    fn a_chunk_damaged_within_gives_nothing_of_itself_where_the_reference_reads() {
        let object = Object::held(A_CHUNK_DAMAGED_WITHIN.to_vec(), WorkMeter::unlimited());
        let memory = || DecoderMemory::of_its_own(u64::MAX);
        let as_the_reference = decoded_by(Unpacked::from_the_start(&object, memory()));
        let every = decoded_by(Unpacked::reading_every_stream(&object, memory()));
        assert_eq!(as_the_reference, b"");
        assert!(
            every.starts_with(b"line 0 of words\nline 1 of words\n"),
            "{every:?}"
        );
    }
}
