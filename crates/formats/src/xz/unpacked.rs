use debar_matching::{ByteWork, SetupWork, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes as _};
use lzma_rust2::filter::StreamFilter;
use lzma_rust2::{Action, FilterConfig, Lzma2Stream, Status};

use crate::byte_stream::ByteStream;
use crate::compressed_bits::CompressedBytes;
use crate::decoded_child::{DamagedContent, DecodedStream};
use crate::filter_chain::FilterChain;
use crate::lzma_history::refers_back_beyond_the_window;
use crate::lzma2_chunks::Lzma2Chunks;
use crate::object::Object;
use crate::xz::block_check::{BlockCheck, CheckKind};
use crate::xz::headers::{
    BlockHeader, BlocksSummary, FilterFlags, FoundAt, IndexRecord, NextInStream, Read, StreamFlags,
    read_block_header_or_index, read_index, read_stream_footer, read_stream_header,
};

const MEBIBYTE: u64 = 1024 * 1024;
const INPUT_CALL_BYTES: u64 = 256 * 1024;
const REFUSAL_SEARCH_BYTES: usize = 64 * 1024;
const LARGEST_DICTIONARY: u64 = 1024 * MEBIBYTE;
const LZMA2_FILTER_ID: u64 = 0x21;
const LARGEST_DICTIONARY_PROPERTY: u8 = 40;
const DICTIONARY_SHIFT: u32 = 11;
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
    largest_history: u64,
    phase: Phase,
    last_block_ended_in_call: Option<u64>,
    ending: Ending,
    decoded: Vec<u8>,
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
    data_start: u64,
    window: u32,
    decoder: Lzma2Stream,
    dictionary: u64,
    filters: FilterChain,
    settled: Vec<u8>,
    handed_out: usize,
    check: BlockCheck,
    uncompressed: u64,
    lzma2_ended: bool,
    history_outgrown: bool,
    chunks: Lzma2Chunks,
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
            work: source.work(),
        }
    }

    fn next_bytes(&mut self, into: &mut [u8]) -> Result<usize, InputError> {
        let mut written = 0usize;
        while written < into.len() {
            let rest = into.get_mut(written..).unwrap_or_default();
            match self.step(rest)? {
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
    fn step(&mut self, into: &mut [u8]) -> Result<Made, InputError> {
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
                let (made, phase) = self.decode(stream, block, into)?;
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
                let data_start = self.input.taken();
                match block(
                    &header,
                    stream.flags.check,
                    self.largest_history,
                    data_start,
                    &self.work,
                ) {
                    Some(block) => {
                        self.last_block_ended_in_call = None;
                        Phase::BlockData(stream, Box::new(block))
                    }
                    None => self.damaged(at, FoundAt::TheNextByte),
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
    ) -> Result<(Made, Phase), InputError> {
        if block.handed_out < block.settled.len() {
            let handed = block.hand_out(into);
            self.work.charge_bytes_within_the_budget(
                ByteWork::Decoded,
                u64::try_from(handed).unwrap_or(u64::MAX),
            )?;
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
        self.decoded.resize(into.len(), 0);
        let produced_before = block.decoder.total_out();
        let result = match block.decoder.process(input, &mut self.decoded, Action::Run) {
            Ok(result) => result,
            Err(error) if self.history_refused(&block, &error) => {
                let before_the_refusal =
                    self.decoded_again_up_to_the_refusal(&block, produced_before, at)?;
                block.filter(&before_the_refusal);
                block.finish_filtering();
                block.history_outgrown = true;
                return Ok((Made::Nothing, Phase::BlockData(stream, block)));
            }
            Err(_) => return Ok((Made::Nothing, self.damaged(at, FoundAt::TheLastByteRead))),
        };
        block
            .chunks
            .consumed(input.get(..result.bytes_consumed).unwrap_or_default())?;
        self.input.consume(result.bytes_consumed);
        block.filter(
            self.decoded
                .get(..result.bytes_produced)
                .unwrap_or_default(),
        );
        if result.status == Status::StreamEnd {
            block.finish_filtering();
            self.last_block_ended_in_call = Some(call_of(self.input.taken().saturating_sub(1)));
        } else if result.bytes_consumed == 0 && result.bytes_produced == 0 {
            return Ok((Made::Nothing, self.damaged(at, FoundAt::TheLastByteRead)));
        }
        Ok((Made::Nothing, Phase::BlockData(stream, block)))
    }

    fn decoded_again_up_to_the_refusal(
        &self,
        block: &Block,
        handed_through: u64,
        refused_call_from: u64,
    ) -> Result<Vec<u8>, InputError> {
        let mut input = self.input.again_from(block.data_start);
        let mut decoder = Lzma2Stream::new(block.window);
        let mut out = vec![0u8; REFUSAL_SEARCH_BYTES];
        let mut before_the_refusal = Vec::new();
        loop {
            let before_the_call = decoder.total_out();
            let fed = usize::try_from(refused_call_from.saturating_sub(input.taken()))
                .unwrap_or(usize::MAX)
                .max(1);
            let available = input.unused()?;
            let available = available
                .get(..fed.min(available.len()))
                .unwrap_or_default();
            let processed = decoder.process(available, &mut out, Action::Run);
            let produced = usize::try_from(decoder.total_out().saturating_sub(before_the_call))
                .unwrap_or(0)
                .min(out.len());
            self.work.charge_bytes_within_the_budget(
                ByteWork::Decoded,
                u64::try_from(produced).unwrap_or(u64::MAX),
            )?;
            let already_handed = usize::try_from(handed_through.saturating_sub(before_the_call))
                .unwrap_or(usize::MAX)
                .min(produced);
            before_the_refusal
                .extend_from_slice(out.get(already_handed..produced).unwrap_or_default());
            let Ok(result) = processed else {
                break;
            };
            input.consume(result.bytes_consumed);
            let stuck = result.bytes_consumed == 0 && result.bytes_produced == 0;
            if stuck || result.status == Status::StreamEnd {
                break;
            }
        }
        Ok(before_the_refusal)
    }

    fn history_refused(&self, block: &Block, error: &std::io::Error) -> bool {
        block.dictionary > self.largest_history
            && block.decoder.total_out() >= self.largest_history
            && refers_back_beyond_the_window(error)
    }

    fn block_end(
        &mut self,
        check: CheckKind,
        block: Block,
    ) -> Result<Read<IndexRecord>, InputError> {
        let compressed = block.decoder.total_in();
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

    fn filter(&mut self, decoded: &[u8]) {
        self.filters.push(decoded, &mut self.settled);
    }

    fn finish_filtering(&mut self) {
        self.filters.finish(&mut self.settled);
        self.lzma2_ended = true;
    }
}

const fn call_of(offset: u64) -> u64 {
    offset / INPUT_CALL_BYTES
}

fn block(
    header: &BlockHeader,
    check: CheckKind,
    largest_history: u64,
    data_start: u64,
    work: &WorkMeter,
) -> Option<Block> {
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
    let window = u32::try_from(dictionary.min(largest_history)).unwrap_or(u32::MAX);
    Some(Block {
        header_length: header.length,
        data_start,
        window,
        decoder: Lzma2Stream::new(window),
        dictionary,
        filters: FilterChain::decoding_in_order(filters),
        settled: Vec::new(),
        handed_out: 0,
        check: BlockCheck::new(check),
        uncompressed: 0,
        lzma2_ended: false,
        history_outgrown: false,
        chunks: Lzma2Chunks::new(work.clone()),
    })
}

fn dictionary_size(property: u8) -> Option<u64> {
    if property > LARGEST_DICTIONARY_PROPERTY {
        return None;
    }
    let size = if property == LARGEST_DICTIONARY_PROPERTY {
        u64::from(u32::MAX)
    } else {
        (2u64 | u64::from(property & 1))
            .checked_shl(u32::from(property / 2).saturating_add(DICTIONARY_SHIFT))?
    };
    (size <= LARGEST_DICTIONARY).then_some(size)
}

fn pre_filter(flags: &FilterFlags) -> Option<FilterConfig> {
    let (_, kind) = PRE_FILTERS.iter().find(|(id, _)| *id == flags.id)?;
    let (branches, alignment): (fn(u32) -> FilterConfig, u32) = match kind {
        PreFilter::Delta => return delta(flags),
        PreFilter::X86 => (FilterConfig::new_bcj_x86, 1),
        PreFilter::ArmThumb => (FilterConfig::new_bcj_arm_thumb, 2),
        PreFilter::PowerPc => (FilterConfig::new_bcj_ppc, 4),
        PreFilter::Arm => (FilterConfig::new_bcj_arm, 4),
        PreFilter::Sparc => (FilterConfig::new_bcj_sparc, 4),
        PreFilter::Ia64 => (FilterConfig::new_bcj_ia64, 16),
    };
    let start = match flags.properties.as_slice() {
        [] => 0,
        [a, b, c, d] => u32::from_le_bytes([*a, *b, *c, *d]),
        _ => return None,
    };
    start.is_multiple_of(alignment).then(|| branches(start))
}

fn delta(flags: &FilterFlags) -> Option<FilterConfig> {
    let [distance_less_one] = flags.properties.as_slice() else {
        return None;
    };
    Some(FilterConfig::new_delta(
        u32::from(*distance_less_one).saturating_add(1),
    ))
}
