use debar_matching::{LzfseWork, SetupWork};

use crate::decoder_history::{DecoderHistory, DecoderMemory, HistoryCharged};
use crate::limits::Limit;
use crate::lzfse::Stop;
use crate::lzfse::block_header::{BlockHeader, Coded, LITERAL_STREAMS};
use crate::lzfse::commands::{Command, Commands, Match};
use crate::lzfse::feed::Feed;
use crate::lzfse::finite_states::{
    BitsFromTheEnd, LiteralStates, PADDING_AFTER_THE_BITS, ValueStates,
};

const MOST_LITERALS: usize = 40_000;
const MOST_MATCHES: u32 = 10_000;
const LITERAL_STATES: usize = 1024;
const LENGTH_STATES: usize = 64;
const DISTANCE_STATES: usize = 256;
const MOST_BITS_FOR_A_MATCH: usize = 54;
const MOST_PAYLOAD_BYTES: usize = 10_000 * MOST_BITS_FOR_A_MATCH / 8 + 1;
const LITERAL_RUN_EXTRA_BITS: [u8; 4] = [2, 3, 5, 8];
const MATCH_LENGTH_EXTRA_BITS: [u8; 4] = [3, 5, 8, 11];
const LENGTHS_WITHOUT_EXTRA_BITS: usize = 16;

fn length_extra_bits(table: [u8; 4], symbol: usize) -> u8 {
    symbol
        .checked_sub(LENGTHS_WITHOUT_EXTRA_BITS)
        .and_then(|at| table.get(at))
        .copied()
        .unwrap_or(0)
}

fn literal_run_extra_bits(symbol: usize) -> u8 {
    length_extra_bits(LITERAL_RUN_EXTRA_BITS, symbol)
}

fn match_length_extra_bits(symbol: usize) -> u8 {
    length_extra_bits(MATCH_LENGTH_EXTRA_BITS, symbol)
}

fn distance_extra_bits(symbol: usize) -> u8 {
    u8::try_from(symbol / 4).unwrap_or(0)
}

pub struct BlockBytes {
    literals: DecoderHistory,
    payload: DecoderHistory,
    padded_payload_bytes: usize,
    _states_charged: HistoryCharged,
}

impl BlockBytes {
    pub fn charged_to(memory: &DecoderMemory) -> Result<Self, Limit> {
        let states = u64::try_from(size_of::<MatchStates>()).unwrap_or(u64::MAX);
        Ok(Self {
            _states_charged: memory.charged(states)?,
            literals: memory.history(MOST_LITERALS)?,
            payload: memory.history(MOST_PAYLOAD_BYTES + PADDING_AFTER_THE_BITS)?,
            padded_payload_bytes: 0,
        })
    }

    fn read_payload<const STREAMS: usize>(
        &mut self,
        coded: &Coded<STREAMS>,
        feed: &mut Feed<'_>,
    ) -> Result<BitsFromTheEnd, Stop> {
        let bytes = usize::try_from(coded.payload_bytes).map_err(|_| Stop::Failed)?;
        let read = bytes.min(MOST_PAYLOAD_BYTES);
        feed.skip(bytes.saturating_sub(read))?;
        self.padded_payload_bytes = read.saturating_add(PADDING_AFTER_THE_BITS);
        let padded = self
            .payload
            .bytes_mut(0..self.padded_payload_bytes)
            .ok_or(Stop::Failed)?;
        let (payload, padding) = padded.split_at_mut(read);
        feed.read_whole(payload)?;
        padding.fill(0);
        BitsFromTheEnd::of(payload, coded.unused_bits).ok_or(Stop::Failed)
    }

    fn padded_payload(&self) -> &[u8] {
        self.payload
            .bytes(0..self.padded_payload_bytes)
            .unwrap_or_default()
    }
}

struct MatchStates {
    literal_runs: ValueStates<LENGTH_STATES>,
    match_lengths: ValueStates<LENGTH_STATES>,
    distances: ValueStates<DISTANCE_STATES>,
}

impl MatchStates {
    fn of(header: &BlockHeader) -> Option<Self> {
        Some(Self {
            literal_runs: ValueStates::of(header.literal_run_weights(), literal_run_extra_bits)?,
            match_lengths: ValueStates::of(header.match_length_weights(), match_length_extra_bits)?,
            distances: ValueStates::of(header.distance_weights(), distance_extra_bits)?,
        })
    }
}

pub struct CodedMatches {
    bytes: Box<BlockBytes>,
    literals_read: usize,
    literals_decoded: usize,
    bits: BitsFromTheEnd,
    states: Option<Box<MatchStates>>,
    at: [u16; 3],
    left: u32,
    distance: usize,
}

impl CodedMatches {
    pub fn read(
        header: &BlockHeader,
        mut bytes: Box<BlockBytes>,
        feed: &mut Feed<'_>,
    ) -> Result<Self, Stop> {
        if header.matches.count > MOST_MATCHES {
            return Err(Stop::Failed);
        }
        let literals_decoded = decode_literals(header, &mut bytes, feed)?;
        let states = if header.matches.count == 0 {
            None
        } else {
            feed.pay(SetupWork::Lzfse(LzfseWork::States {
                states: LENGTH_STATES + LENGTH_STATES + DISTANCE_STATES,
            }))?;
            Some(Box::new(MatchStates::of(header).ok_or(Stop::Failed)?))
        };
        let bits = bytes.read_payload(&header.matches, feed)?;
        Ok(Self {
            bytes,
            literals_read: 0,
            literals_decoded,
            bits,
            states,
            at: header.matches.states,
            left: header.matches.count,
            distance: 0,
        })
    }

    fn next_match(&mut self) -> Option<Command> {
        let states = self.states.as_ref()?;
        let [run_state, length_state, distance_state] = &mut self.at;
        let mut held = self.bits.held(self.bytes.padded_payload())?;
        let literals = states.literal_runs.decode(run_state, &mut held)?;
        let length = states.match_lengths.decode(length_state, &mut held)?;
        let distance = states.distances.decode(distance_state, &mut held)?;
        self.bits.used(&held)?;
        if distance > 0 {
            self.distance = usize::try_from(distance).ok()?;
        }
        Some(Command {
            literals: usize::try_from(literals).ok()?,
            matched: Some(Match {
                length: usize::try_from(length).ok()?,
                distance: self.distance,
            }),
        })
    }
}

impl From<CodedMatches> for Box<BlockBytes> {
    fn from(matches: CodedMatches) -> Self {
        matches.bytes
    }
}

fn decode_literals(
    header: &BlockHeader,
    bytes: &mut BlockBytes,
    feed: &mut Feed<'_>,
) -> Result<usize, Stop> {
    let literals = usize::try_from(header.literals.count)
        .ok()
        .map(|literals| literals.next_multiple_of(LITERAL_STREAMS))
        .filter(|literals| *literals <= MOST_LITERALS)
        .ok_or(Stop::Failed)?;
    let table = if literals == 0 {
        None
    } else {
        feed.pay(SetupWork::Lzfse(LzfseWork::Literals { literals }))?;
        feed.pay(SetupWork::Lzfse(LzfseWork::States {
            states: LITERAL_STATES,
        }))?;
        LiteralStates::<LITERAL_STATES>::of(header.literal_weights())
    };
    let mut bits = bytes.read_payload(&header.literals, feed)?;
    if literals == 0 {
        return Ok(0);
    }
    let table = table.ok_or(Stop::Failed)?;
    let payload = bytes
        .payload
        .bytes(0..bytes.padded_payload_bytes)
        .ok_or(Stop::Failed)?;
    let mut states = header.literals.states;
    let (groups, _) = bytes
        .literals
        .bytes_mut(0..literals)
        .ok_or(Stop::Failed)?
        .as_chunks_mut::<LITERAL_STREAMS>();
    for group in groups {
        table
            .decode(&mut states, &mut bits, payload, group)
            .ok_or(Stop::Failed)?;
    }
    Ok(literals)
}

impl Commands for CodedMatches {
    fn next(&mut self, _feed: &mut Feed<'_>) -> Result<Option<Command>, Stop> {
        if self.left == 0 {
            return Ok(None);
        }
        self.left = self.left.saturating_sub(1);
        self.next_match().map(Some).ok_or(Stop::Failed)
    }

    fn literals(&mut self, _feed: &mut Feed<'_>, into: &mut [u8]) -> Result<usize, Stop> {
        let left = self.literals_decoded.saturating_sub(self.literals_read);
        let count = left.min(into.len());
        let end = self.literals_read.saturating_add(count);
        let (Some(bytes), Some(slots)) = (
            self.bytes.literals.bytes(self.literals_read..end),
            into.get_mut(..count).filter(|slots| !slots.is_empty()),
        ) else {
            return Err(Stop::Failed);
        };
        slots.copy_from_slice(bytes);
        self.literals_read = end;
        Ok(count)
    }
}
