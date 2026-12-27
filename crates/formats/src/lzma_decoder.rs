mod in_passes;

use debar_matching::{Codec, Decoded, SetupWork, WorkMeter};
use debar_platform::input::InputError;

use crate::decoder_history::DecoderMemory;
use crate::decoding_tally::DecodingTally;
use crate::lzma_history::History;
use crate::lzma_range_coder::{BitCoder, LEARNS, LOOKS};

pub use in_passes::{LzmaAnswer, LzmaInPasses};

const PROBABILITY_START: u16 = 1024;
const STATES: usize = 12;
const LARGEST_POSITION_STATES: usize = 16;
const CONTEXTS: usize = STATES * LARGEST_POSITION_STATES;
const LITERAL_PROBABILITIES: usize = 0x300;
const LITERAL_SYMBOLS_END: usize = 0x100;
const BYTE_BITS: u32 = 8;
const LARGEST_LITERAL_STATE_BITS: u32 = 12;
const CHUNK_LITERAL_STATE_BITS: u32 = 4;
const LOW_LENGTH_BITS: u32 = 3;
const MIDDLE_LENGTH_BITS: u32 = 3;
const HIGH_LENGTH_BITS: u32 = 8;
const LOW_LENGTHS: usize = 1 << LOW_LENGTH_BITS;
const MIDDLE_LENGTHS: usize = 1 << MIDDLE_LENGTH_BITS;
const HIGH_LENGTHS: usize = 1 << HIGH_LENGTH_BITS;
const LOW_LENGTH_COUNT: u32 = 1 << LOW_LENGTH_BITS;
const MIDDLE_LENGTH_COUNT: u32 = 1 << MIDDLE_LENGTH_BITS;
const POSITION_STATE_BITS: usize = LARGEST_POSITION_STATES - 1;
const SLOTS: usize = 1 << SLOT_BITS;
const ALIGNED_DISTANCES: usize = 1 << ALIGN_BITS;
const SHORTEST_MATCH: u32 = 2;
const LENGTH_STATES: usize = 4;
const SLOT_BITS: u32 = 6;
const FIRST_MODELLED_SLOT: u32 = 4;
const FIRST_DIRECT_SLOT: u32 = 14;
const MODELLED_DISTANCE_PROBABILITIES: usize = 115;
const ALIGN_BITS: u32 = 4;
const END_MARKER_DISTANCE: u32 = u32::MAX;
const STATES_AFTER_A_LITERAL: usize = 7;
const RANGE_CODER_START_BYTES: usize = 5;
pub const LONGEST_SYMBOL_INPUT: usize = 20;
const SMALLEST_CHECKED_DICTIONARY: u64 = 4096;
const LONGEST_MATCH: usize = 273;
const BYTES_DECODED_BETWEEN_CHARGES: u64 = 4096;
pub const LONGEST_EARLIER_READ: usize = LONGEST_MATCH + 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LzmaProperties {
    literal_context_bits: u32,
    literal_position_bits: u32,
    position_bits: u32,
    pub dictionary: u32,
}

impl LzmaProperties {
    const LARGEST_COMBINED: u8 = 224;

    fn literal_state_bits(self) -> u32 {
        self.literal_context_bits
            .saturating_add(self.literal_position_bits)
            .min(LARGEST_LITERAL_STATE_BITS)
    }

    #[must_use]
    pub fn probability_bytes(self) -> u64 {
        probability_bytes(self.literal_state_bits())
    }

    #[must_use]
    pub fn read(lc_lp_pb: u8, dictionary: u32) -> Option<Self> {
        if lc_lp_pb > Self::LARGEST_COMBINED {
            return None;
        }
        let combined = u32::from(lc_lp_pb);
        Some(Self {
            literal_context_bits: combined % 9,
            literal_position_bits: (combined / 9) % 5,
            position_bits: combined / 45,
            dictionary,
        })
    }

    pub(crate) fn fit_chunks(self) -> bool {
        self.literal_context_bits
            .saturating_add(self.literal_position_bits)
            <= CHUNK_LITERAL_STATE_BITS
    }
}

fn charge_a_model(literal_state_bits: u32, work: &WorkMeter) {
    work.charge_setup(SetupWork::LzmaModel {
        literal_coders: u64::try_from(literal_states(literal_state_bits)).unwrap_or(u64::MAX),
    });
}

fn low_byte(node: usize) -> u8 {
    let [low, ..] = node.to_le_bytes();
    low
}

fn low_bits(count: u32) -> u64 {
    1u64.checked_shl(count)
        .map_or(u64::MAX, |bit| bit.wrapping_sub(1))
}

fn literal_states(literal_state_bits: u32) -> usize {
    1usize << literal_state_bits.min(LARGEST_LITERAL_STATE_BITS)
}

fn literal_probabilities(literal_state_bits: u32) -> usize {
    LITERAL_PROBABILITIES.saturating_mul(literal_states(literal_state_bits))
}

fn probability_bytes(literal_state_bits: u32) -> u64 {
    let count = FIXED_PROBABILITIES.saturating_add(literal_probabilities(literal_state_bits));
    u64::try_from(count.saturating_mul(std::mem::size_of::<u16>())).unwrap_or(u64::MAX)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LzmaStop {
    OutputFull,
    OutputFullInsideAMatch,
    InputShort,
    EndMarker,
    EndMarkerUnfinished,
    Corrupt,
    HistoryOutgrown,
}

#[derive(Debug, Clone)]
pub struct LzmaBounds {
    pub most_output: u64,
    pub history: DecoderMemory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistoryNotAllocated {
    pub bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LzmaDecoded {
    pub consumed: usize,
    pub stop: LzmaStop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EarlierRead {
    Read,
    NotKept,
}

pub trait EarlierOutput {
    fn read(&mut self, position: u64, into: &mut [u8]) -> Result<EarlierRead, InputError>;
}

pub struct NoEarlierOutput;

impl EarlierOutput for NoEarlierOutput {
    fn read(&mut self, _position: u64, _into: &mut [u8]) -> Result<EarlierRead, InputError> {
        Ok(EarlierRead::NotKept)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EarlierByte {
    position: u64,
    byte: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Symbol {
    Literal(u8),
    ShortRep,
    Match { length: u32, distance: u32 },
    Rep { length: u32, which: usize },
    EndMarker,
}

struct Probabilities {
    is_match: [[u16; LARGEST_POSITION_STATES]; STATES],
    is_rep: [u16; STATES],
    is_rep_g0: [u16; STATES],
    is_rep_g1: [u16; STATES],
    is_rep_g2: [u16; STATES],
    is_rep0_long: [[u16; LARGEST_POSITION_STATES]; STATES],
    literals: Vec<[u16; LITERAL_PROBABILITIES]>,
    slots: [[u16; SLOTS]; LENGTH_STATES],
    modelled_distances: [u16; MODELLED_DISTANCE_PROBABILITIES],
    align: [u16; ALIGNED_DISTANCES],
    match_lengths: LengthProbabilities,
    rep_lengths: LengthProbabilities,
}

struct LengthProbabilities {
    choice: u16,
    second_choice: u16,
    low: [[u16; LOW_LENGTHS]; LARGEST_POSITION_STATES],
    middle: [[u16; MIDDLE_LENGTHS]; LARGEST_POSITION_STATES],
    high: [u16; HIGH_LENGTHS],
}

const LENGTH_PROBABILITIES: usize =
    LARGEST_POSITION_STATES * LOW_LENGTHS + LARGEST_POSITION_STATES * MIDDLE_LENGTHS + HIGH_LENGTHS;
const FIXED_PROBABILITIES: usize = 2 * CONTEXTS
    + 4 * STATES
    + LENGTH_STATES * SLOTS
    + MODELLED_DISTANCE_PROBABILITIES
    + ALIGNED_DISTANCES
    + 2 * LENGTH_PROBABILITIES;

impl LengthProbabilities {
    const fn new() -> Self {
        Self {
            choice: PROBABILITY_START,
            second_choice: PROBABILITY_START,
            low: [[PROBABILITY_START; LOW_LENGTHS]; LARGEST_POSITION_STATES],
            middle: [[PROBABILITY_START; MIDDLE_LENGTHS]; LARGEST_POSITION_STATES],
            high: [PROBABILITY_START; HIGH_LENGTHS],
        }
    }

    #[inline]
    fn length<const LEARNING: bool>(
        &mut self,
        coder: &mut BitCoder<'_, LEARNING>,
        position_state: usize,
    ) -> u32 {
        let position_state = position_state & POSITION_STATE_BITS;
        if coder.bit(&mut self.choice) == 0 {
            return self
                .low
                .get_mut(position_state)
                .map_or(0, |low| coder.tree(low));
        }
        if coder.bit(&mut self.second_choice) == 0 {
            let middle = self
                .middle
                .get_mut(position_state)
                .map_or(0, |middle| coder.tree(middle));
            return LOW_LENGTH_COUNT.wrapping_add(middle);
        }
        LOW_LENGTH_COUNT
            .wrapping_add(MIDDLE_LENGTH_COUNT)
            .wrapping_add(coder.tree(&mut self.high))
    }
}

impl Probabilities {
    fn new(literal_state_bits: u32) -> Option<Box<Self>> {
        let count = literal_states(literal_state_bits);
        let mut literals = Vec::new();
        literals.try_reserve_exact(count).ok()?;
        literals.resize(count, [PROBABILITY_START; LITERAL_PROBABILITIES]);
        Some(Box::new(Self {
            is_match: [[PROBABILITY_START; LARGEST_POSITION_STATES]; STATES],
            is_rep: [PROBABILITY_START; STATES],
            is_rep_g0: [PROBABILITY_START; STATES],
            is_rep_g1: [PROBABILITY_START; STATES],
            is_rep_g2: [PROBABILITY_START; STATES],
            is_rep0_long: [[PROBABILITY_START; LARGEST_POSITION_STATES]; STATES],
            literals,
            slots: [[PROBABILITY_START; SLOTS]; LENGTH_STATES],
            modelled_distances: [PROBABILITY_START; MODELLED_DISTANCE_PROBABILITIES],
            align: [PROBABILITY_START; ALIGNED_DISTANCES],
            match_lengths: LengthProbabilities::new(),
            rep_lengths: LengthProbabilities::new(),
        }))
    }

    fn reset(&mut self) {
        self.is_match = [[PROBABILITY_START; LARGEST_POSITION_STATES]; STATES];
        self.is_rep = [PROBABILITY_START; STATES];
        self.is_rep_g0 = [PROBABILITY_START; STATES];
        self.is_rep_g1 = [PROBABILITY_START; STATES];
        self.is_rep_g2 = [PROBABILITY_START; STATES];
        self.is_rep0_long = [[PROBABILITY_START; LARGEST_POSITION_STATES]; STATES];
        self.literals
            .fill([PROBABILITY_START; LITERAL_PROBABILITIES]);
        self.slots = [[PROBABILITY_START; SLOTS]; LENGTH_STATES];
        self.modelled_distances = [PROBABILITY_START; MODELLED_DISTANCE_PROBABILITIES];
        self.align = [PROBABILITY_START; ALIGNED_DISTANCES];
        self.match_lengths = LengthProbabilities::new();
        self.rep_lengths = LengthProbabilities::new();
    }
}

#[derive(Default)]
struct Untallied {
    looks_ahead: u64,
    copies: u64,
    bytes_not_from_a_literal: u64,
    produced_when_tallied: u64,
}

pub struct LzmaDecoder {
    tally: DecodingTally,
    untallied: Untallied,
    properties: LzmaProperties,
    probabilities: Box<Probabilities>,
    range: u32,
    code: u32,
    started: bool,
    state: usize,
    reps: [u32; 4],
    history: History,
    produced: u64,
    since_dictionary_reset: u64,
    position_mask: u64,
    literal_position_mask: u64,
    copy_left: Option<(u32, u32)>,
    stopped: Option<LzmaStop>,
    pass_restarted_at: u64,
    pass_ends_after_the_symbol: bool,
    holding_input: bool,
    bytes_read_behind_the_symbol_looked_at: u64,
    output_ends_at: Option<u64>,
    byte_after_an_earlier_copy: Option<EarlierByte>,
    literal_lacking_its_match_byte: Option<u64>,
}

impl LzmaDecoder {
    pub fn new(
        properties: LzmaProperties,
        bounds: LzmaBounds,
        work: WorkMeter,
    ) -> Result<Self, HistoryNotAllocated> {
        let literal_state_bits = properties.literal_state_bits();
        charge_a_model(literal_state_bits, &work);
        Self::growing(properties, literal_state_bits, bounds, work)
    }

    pub(crate) fn for_chunks(
        dictionary: u32,
        bounds: LzmaBounds,
        work: WorkMeter,
    ) -> Result<Self, HistoryNotAllocated> {
        work.charge_setup(SetupWork::Lzma2Decoder);
        let properties = LzmaProperties {
            literal_context_bits: 0,
            literal_position_bits: 0,
            position_bits: 0,
            dictionary,
        };
        Self::growing(properties, CHUNK_LITERAL_STATE_BITS, bounds, work)
    }

    fn growing(
        properties: LzmaProperties,
        literal_state_bits: u32,
        bounds: LzmaBounds,
        work: WorkMeter,
    ) -> Result<Self, HistoryNotAllocated> {
        let reach = u64::from(properties.dictionary)
            .max(SMALLEST_CHECKED_DICTIONARY)
            .min(bounds.most_output)
            .min(bounds.history.room_left());
        let reach = usize::try_from(reach).map_err(|_| HistoryNotAllocated { bytes: reach })?;
        let probabilities = Probabilities::new(literal_state_bits).ok_or(HistoryNotAllocated {
            bytes: probability_bytes(literal_state_bits),
        })?;
        Ok(Self::with_parts(
            properties,
            probabilities,
            History::growing(reach, bounds.history),
            work,
        ))
    }

    pub fn writing_into(
        properties: LzmaProperties,
        buffer: Vec<u8>,
        output_length: usize,
        work: WorkMeter,
    ) -> Result<Self, Vec<u8>> {
        charge_a_model(properties.literal_state_bits(), &work);
        let history = History::lent(buffer, output_length)?;
        let Some(probabilities) = Probabilities::new(properties.literal_state_bits()) else {
            return Err(history.into_bytes());
        };
        let mut decoder = Self::with_parts(properties, probabilities, history, work);
        decoder.output_ends_at = u64::try_from(output_length).ok();
        Ok(decoder)
    }

    #[must_use]
    pub fn into_buffer(self) -> Vec<u8> {
        self.history.into_bytes()
    }

    fn with_parts(
        properties: LzmaProperties,
        probabilities: Box<Probabilities>,
        history: History,
        work: WorkMeter,
    ) -> Self {
        Self {
            tally: DecodingTally::new(work, Codec::Lzma),
            untallied: Untallied::default(),
            properties,
            probabilities,
            range: u32::MAX,
            code: 0,
            started: false,
            state: 0,
            reps: [0; 4],
            history,
            produced: 0,
            since_dictionary_reset: 0,
            position_mask: low_bits(properties.position_bits),
            literal_position_mask: low_bits(properties.literal_position_bits),
            copy_left: None,
            stopped: None,
            pass_restarted_at: 0,
            pass_ends_after_the_symbol: false,
            holding_input: false,
            bytes_read_behind_the_symbol_looked_at: 0,
            output_ends_at: None,
            byte_after_an_earlier_copy: None,
            literal_lacking_its_match_byte: None,
        }
    }

    #[must_use]
    pub const fn history_bytes(&self) -> usize {
        self.history.reach()
    }

    pub fn decode(
        &mut self,
        input: &[u8],
        output: &mut Vec<u8>,
        room: usize,
    ) -> Result<LzmaDecoded, InputError> {
        self.decode_reading_back(input, output, room, &mut NoEarlierOutput)
    }

    pub fn decode_reading_back<E: EarlierOutput>(
        &mut self,
        input: &[u8],
        output: &mut Vec<u8>,
        room: usize,
        earlier: &mut E,
    ) -> Result<LzmaDecoded, InputError> {
        let mut consumed = 0usize;
        let stop = self.decode_into(input, &mut consumed, output, room, earlier);
        self.history.hand_over(output);
        let stop = stop?;
        self.tally_the_steps_since_the_last()?;
        Ok(LzmaDecoded { consumed, stop })
    }

    pub(crate) fn reset_dictionary(&mut self) {
        self.since_dictionary_reset = 0;
        self.history.forget();
    }

    pub(crate) fn reset_state(&mut self) {
        self.probabilities.reset();
        self.state = 0;
        self.reps = [0; 4];
    }

    pub(crate) fn take_properties(&mut self, properties: LzmaProperties) {
        self.properties.literal_context_bits = properties.literal_context_bits;
        self.properties.literal_position_bits = properties.literal_position_bits;
        self.properties.position_bits = properties.position_bits;
        self.position_mask = low_bits(properties.position_bits);
        self.literal_position_mask = low_bits(properties.literal_position_bits);
    }

    pub(crate) const fn restart_range_coder(&mut self) {
        self.started = false;
        self.range = u32::MAX;
        self.code = 0;
        self.copy_left = None;
    }

    pub(crate) fn bytes_left_of_a_copy(&self) -> u64 {
        self.copy_left.map_or(0, |(_, left)| u64::from(left))
    }

    pub(crate) const fn bytes_read_behind_the_symbol_looked_at(&self) -> u64 {
        self.bytes_read_behind_the_symbol_looked_at
    }

    pub(crate) const fn ended_cleanly(&self) -> bool {
        self.started && self.code == 0 && self.copy_left.is_none()
    }

    pub(crate) fn take_uncompressed(
        &mut self,
        bytes: &[u8],
        output: &mut Vec<u8>,
    ) -> Option<LzmaStop> {
        let extended = self.history.extend(bytes, output);
        self.history.hand_over(output);
        if extended.is_err() {
            return Some(self.stop(LzmaStop::HistoryOutgrown));
        }
        self.advanced(bytes.len());
        self.not_from_literals(bytes.len());
        None
    }

    fn tally_the_steps_since_the_last(&mut self) -> Result<(), InputError> {
        let untallied = std::mem::replace(
            &mut self.untallied,
            Untallied {
                produced_when_tallied: self.produced,
                ..Untallied::default()
            },
        );
        let literals = self
            .produced
            .saturating_sub(untallied.produced_when_tallied)
            .saturating_sub(untallied.bytes_not_from_a_literal);
        self.tally.steps_taken(Decoded {
            symbols: literals
                .saturating_add(untallied.copies)
                .saturating_add(untallied.looks_ahead),
            matches: untallied.copies,
            bytes_made: untallied.bytes_not_from_a_literal,
            ..Decoded::default()
        })
    }

    fn not_from_literals(&mut self, count: usize) {
        self.untallied.bytes_not_from_a_literal = self
            .untallied
            .bytes_not_from_a_literal
            .saturating_add(u64::try_from(count).unwrap_or(u64::MAX));
    }

    fn decode_into<E: EarlierOutput>(
        &mut self,
        input: &[u8],
        consumed: &mut usize,
        output: &mut Vec<u8>,
        room: usize,
        earlier: &mut E,
    ) -> Result<LzmaStop, InputError> {
        if let Some(stop) = self.stopped {
            return Ok(stop);
        }
        self.pass_restarted_at = self.produced;
        if !self.started {
            match input.first() {
                None => return Ok(LzmaStop::InputShort),
                Some(0) => {}
                Some(_) => return Ok(self.stop(LzmaStop::Corrupt)),
            }
            let Some(&[_, c0, c1, c2, c3]) = input.get(..RANGE_CODER_START_BYTES) else {
                return Ok(LzmaStop::InputShort);
            };
            self.code = u32::from_be_bytes([c0, c1, c2, c3]);
            self.started = true;
            *consumed = RANGE_CODER_START_BYTES;
        }
        let end = self
            .produced
            .saturating_add(u64::try_from(room).unwrap_or(u64::MAX));
        let end = self.output_ends_at.map_or(end, |ends_at| end.min(ends_at));
        let mut completing_held_input = std::mem::take(&mut self.holding_input);
        loop {
            if let Some(stop) = self.copy(output, end)
                && let Some(stop) = self.unless_copied_from_earlier(stop, output, end, earlier)?
            {
                return Ok(stop);
            }
            if std::mem::take(&mut self.pass_ends_after_the_symbol) {
                self.pass_restarted_at = self.produced;
            }
            if self.produced >= end {
                return Ok(LzmaStop::OutputFull);
            }
            self.fetch_a_far_match_byte(earlier)?;
            let unread = input.get(*consumed..).unwrap_or_default();
            let near_the_end = unread.len() < LONGEST_SYMBOL_INPUT;
            if near_the_end {
                self.untallied.looks_ahead = self.untallied.looks_ahead.saturating_add(1);
            }
            if near_the_end && !self.symbol_fits(unread) {
                if self.literal_lacking_its_match_byte.take().is_some() {
                    return Ok(self.stop(LzmaStop::HistoryOutgrown));
                }
                self.holding_input = !unread.is_empty();
                return Ok(LzmaStop::InputShort);
            }
            let alone = near_the_end || std::mem::take(&mut completing_held_input);
            if alone {
                self.pass_restarted_at = self.produced;
            }
            let mut coder = BitCoder::<LEARNS>::new(self.range, self.code, unread);
            let pause = end.min(self.produced.saturating_add(BYTES_DECODED_BETWEEN_CHARGES));
            let stop = self.decode_symbols(&mut coder, output, end, pause, alone);
            let (range, code, read) = coder.finish();
            self.range = range;
            self.code = code;
            *consumed = consumed.saturating_add(read);
            if self.produced >= pause {
                self.tally_the_steps_since_the_last()?;
            }
            if let Some(stop) = stop
                && let Some(stop) = self.unless_copied_from_earlier(stop, output, end, earlier)?
            {
                return Ok(stop);
            }
            self.pass_ends_after_the_symbol = alone;
        }
    }

    #[inline]
    fn decode_one_symbol(
        &mut self,
        coder: &mut BitCoder<'_, LEARNS>,
        output: &mut Vec<u8>,
    ) -> Option<LzmaStop> {
        let Some(symbol) = self.normalised_symbol(coder) else {
            if self.literal_lacking_its_match_byte.take().is_some() {
                return Some(self.stop(LzmaStop::HistoryOutgrown));
            }
            return Some(LzmaStop::InputShort);
        };
        if matches!(symbol, Symbol::EndMarker) && !coder.finished_cleanly() {
            return Some(self.stop(LzmaStop::EndMarkerUnfinished));
        }
        self.apply(symbol, output)
    }

    fn decode_symbols(
        &mut self,
        coder: &mut BitCoder<'_, LEARNS>,
        output: &mut Vec<u8>,
        end: u64,
        pause: u64,
        alone: bool,
    ) -> Option<LzmaStop> {
        loop {
            if let Some(stop) = self.decode_one_symbol(coder, output) {
                return Some(stop);
            }
            if alone {
                return None;
            }
            if self.copy_left.is_some()
                && let Some(stop) = self.copy(output, end)
            {
                return Some(stop);
            }
            if self.produced >= pause || coder.unread() < LONGEST_SYMBOL_INPUT {
                return None;
            }
        }
    }

    #[must_use]
    pub const fn produced(&self) -> u64 {
        self.produced
    }

    #[must_use]
    pub fn pass_began_at(&self) -> u64 {
        let past_the_last_boundary = self
            .produced
            .checked_rem(self.checked_dictionary())
            .unwrap_or(0);
        self.pass_restarted_at
            .max(self.produced.saturating_sub(past_the_last_boundary))
    }

    fn checked_dictionary(&self) -> u64 {
        u64::from(self.properties.dictionary).max(SMALLEST_CHECKED_DICTIONARY)
    }

    fn stop(&mut self, stop: LzmaStop) -> LzmaStop {
        self.stopped = Some(stop);
        stop
    }

    fn symbol_fits(&mut self, unread: &[u8]) -> bool {
        self.symbol_that_fits(unread).is_some()
    }

    fn symbol_that_fits(&mut self, unread: &[u8]) -> Option<Symbol> {
        let mut coder = BitCoder::<LOOKS>::new(self.range, self.code, unread);
        let symbol = self.read_symbol(&mut coder)?;
        let behind_the_symbol = coder.unread();
        let fits = coder.normalised_after_the_symbol();
        let read = behind_the_symbol.saturating_sub(coder.unread());
        self.bytes_read_behind_the_symbol_looked_at = u64::try_from(read).unwrap_or(0);
        fits.then_some(symbol)
    }

    #[inline]
    fn normalised_symbol<const LEARNING: bool>(
        &mut self,
        coder: &mut BitCoder<'_, LEARNING>,
    ) -> Option<Symbol> {
        let symbol = self.read_symbol(coder)?;
        coder.normalised_after_the_symbol().then_some(symbol)
    }

    fn position_state(&self) -> usize {
        usize::try_from(self.since_dictionary_reset & self.position_mask).unwrap_or(0)
            & POSITION_STATE_BITS
    }

    #[inline]
    fn read_symbol<const LEARNING: bool>(
        &mut self,
        coder: &mut BitCoder<'_, LEARNING>,
    ) -> Option<Symbol> {
        let position_state = self.position_state();
        let state = self.state.min(STATES - 1);
        let probabilities = &mut self.probabilities;
        let is_match = probabilities
            .is_match
            .get_mut(state)?
            .get_mut(position_state)?;
        if coder.bit(is_match) == 0 {
            return self.read_literal(coder).map(Symbol::Literal);
        }
        if coder.bit(probabilities.is_rep.get_mut(state)?) == 0 {
            let length = probabilities.match_lengths.length(coder, position_state);
            let distance = Self::read_distance(probabilities, coder, length)?;
            if distance == END_MARKER_DISTANCE {
                return Some(Symbol::EndMarker);
            }
            return Some(Symbol::Match {
                length: length.wrapping_add(SHORTEST_MATCH),
                distance,
            });
        }
        let which = if coder.bit(probabilities.is_rep_g0.get_mut(state)?) == 0 {
            let is_rep0_long = probabilities
                .is_rep0_long
                .get_mut(state)?
                .get_mut(position_state)?;
            if coder.bit(is_rep0_long) == 0 {
                return Some(Symbol::ShortRep);
            }
            0
        } else if coder.bit(probabilities.is_rep_g1.get_mut(state)?) == 0 {
            1
        } else if coder.bit(probabilities.is_rep_g2.get_mut(state)?) == 0 {
            2
        } else {
            3
        };
        let length = probabilities.rep_lengths.length(coder, position_state);
        Some(Symbol::Rep {
            length: length.wrapping_add(SHORTEST_MATCH),
            which,
        })
    }

    #[inline]
    fn read_literal<const LEARNING: bool>(
        &mut self,
        coder: &mut BitCoder<'_, LEARNING>,
    ) -> Option<u8> {
        let previous = usize::from(self.history.previous_byte());
        let position =
            usize::try_from(self.since_dictionary_reset & self.literal_position_mask).ok()?;
        let context_bits = self.properties.literal_context_bits;
        let literal_state = position.wrapping_shl(context_bits)
            | previous.wrapping_shr(BYTE_BITS.wrapping_sub(context_bits));
        if self.state < STATES_AFTER_A_LITERAL {
            let probabilities = self.probabilities.literals.get_mut(literal_state)?;
            let plain = probabilities.first_chunk_mut::<LITERAL_SYMBOLS_END>()?;
            return Some(coder.byte_tree(plain));
        }
        let Some(byte) = self.match_byte() else {
            self.literal_lacking_its_match_byte = Some(self.produced);
            return None;
        };
        let mut match_byte = usize::from(byte);
        let probabilities = self.probabilities.literals.get_mut(literal_state)?;
        let mut symbol = 1usize;
        while symbol < LITERAL_SYMBOLS_END {
            let match_bit = (match_byte >> 7) & 1;
            match_byte <<= 1;
            let at = LITERAL_SYMBOLS_END
                .wrapping_add(match_bit << 8)
                .wrapping_add(symbol);
            let bit = usize::from(coder.bit(probabilities.get_mut(at)?) == 1);
            symbol = (symbol << 1) | bit;
            if match_bit != bit {
                break;
            }
        }
        while let Some(probability) = probabilities.get_mut(symbol)
            && symbol < LITERAL_SYMBOLS_END
        {
            symbol = (symbol << 1) | usize::from(coder.bit(probability) == 1);
        }
        Some(low_byte(symbol))
    }

    fn read_distance<const LEARNING: bool>(
        probabilities: &mut Probabilities,
        coder: &mut BitCoder<'_, LEARNING>,
        length: u32,
    ) -> Option<u32> {
        let length_state = usize::try_from(length)
            .unwrap_or(usize::MAX)
            .min(LENGTH_STATES - 1);
        let slot = coder.tree(probabilities.slots.get_mut(length_state)?);
        if slot < FIRST_MODELLED_SLOT {
            return Some(slot);
        }
        let direct_bits = (slot >> 1).wrapping_sub(1);
        let base = (2 | (slot & 1)).checked_shl(direct_bits)?;
        if slot < FIRST_DIRECT_SLOT {
            let at = usize::try_from(base.checked_sub(slot)?).ok()?;
            let modelled = probabilities.modelled_distances.get_mut(at..)?;
            return base.checked_add(coder.reverse_tree(modelled, direct_bits)?);
        }
        let direct = coder.direct_bits(direct_bits.checked_sub(ALIGN_BITS)?);
        let aligned = coder.reverse_tree(&mut probabilities.align, ALIGN_BITS)?;
        Some(
            base.wrapping_add(direct.wrapping_shl(ALIGN_BITS))
                .wrapping_add(aligned),
        )
    }

    fn apply(&mut self, symbol: Symbol, output: &mut Vec<u8>) -> Option<LzmaStop> {
        let state = self.state;
        let after_literal = state < STATES_AFTER_A_LITERAL;
        match symbol {
            Symbol::Literal(byte) => {
                self.state = match state {
                    0..=3 => 0,
                    4..=9 => state.saturating_sub(3),
                    _ => state.saturating_sub(6),
                };
                self.emit(byte, output)
            }
            Symbol::EndMarker => Some(self.stop(LzmaStop::EndMarker)),
            Symbol::Match { length, distance } => {
                self.reps = [distance, self.reps[0], self.reps[1], self.reps[2]];
                self.state = if after_literal { 7 } else { 10 };
                self.start_copy(length)
            }
            Symbol::ShortRep => {
                if self.since_dictionary_reset == 0 {
                    return Some(self.stop(LzmaStop::Corrupt));
                }
                self.state = if after_literal { 9 } else { 11 };
                self.start_copy(1)
            }
            Symbol::Rep { length, which } => {
                if self.since_dictionary_reset == 0 {
                    return Some(self.stop(LzmaStop::Corrupt));
                }
                let [rep0, rep1, rep2, rep3] = self.reps;
                self.reps = match which {
                    0 => [rep0, rep1, rep2, rep3],
                    1 => [rep1, rep0, rep2, rep3],
                    2 => [rep2, rep0, rep1, rep3],
                    _ => [rep3, rep0, rep1, rep2],
                };
                self.state = if after_literal { 8 } else { 11 };
                self.start_copy(length)
            }
        }
    }

    fn start_copy(&mut self, length: u32) -> Option<LzmaStop> {
        let distance = self.reps[0];
        let reachable = self.since_dictionary_reset.min(self.checked_dictionary());
        if u64::from(distance) >= reachable {
            return Some(self.stop(LzmaStop::Corrupt));
        }
        self.copy_left = Some((distance, length));
        self.untallied.copies = self.untallied.copies.wrapping_add(1);
        None
    }

    fn copy(&mut self, output: &mut Vec<u8>, end: u64) -> Option<LzmaStop> {
        let (distance, left) = self.copy_left?;
        if !self.history.reaches(distance) {
            return Some(LzmaStop::HistoryOutgrown);
        }
        let count = self.copy_count(left, end);
        if self.history.copy_match(distance, count, output).is_err() {
            return Some(self.stop(LzmaStop::HistoryOutgrown));
        }
        self.copied(distance, left, count)
    }

    fn copy_count(&self, left: u32, end: u64) -> usize {
        let count = u64::from(left).min(end.saturating_sub(self.produced));
        usize::try_from(count).unwrap_or(usize::MAX)
    }

    fn unless_copied_from_earlier<E: EarlierOutput>(
        &mut self,
        stop: LzmaStop,
        output: &mut Vec<u8>,
        end: u64,
        earlier: &mut E,
    ) -> Result<Option<LzmaStop>, InputError> {
        let waiting_for_earlier_output =
            stop == LzmaStop::HistoryOutgrown && self.stopped.is_none();
        let Some((distance, left)) = self.copy_left.filter(|_| waiting_for_earlier_output) else {
            return Ok(Some(stop));
        };
        let count = self.copy_count(left, end);
        if !self.copy_from_earlier_output(distance, count, output, earlier)? {
            return Ok(Some(self.stop(LzmaStop::HistoryOutgrown)));
        }
        Ok(self.copied(distance, left, count))
    }

    fn copy_from_earlier_output<E: EarlierOutput>(
        &mut self,
        distance: u32,
        count: usize,
        output: &mut Vec<u8>,
        earlier: &mut E,
    ) -> Result<bool, InputError> {
        if count == 0 {
            return Ok(true);
        }
        let Some(from) = self
            .produced
            .checked_sub(u64::from(distance))
            .and_then(|after| after.checked_sub(1))
        else {
            return Ok(false);
        };
        let mut far = [0u8; LONGEST_EARLIER_READ];
        let Some(read) = count
            .checked_add(1)
            .and_then(|with_the_next| far.get_mut(..with_the_next))
        else {
            return Ok(false);
        };
        if earlier.read(from, read)? == EarlierRead::NotKept {
            return Ok(false);
        }
        let (copied, next) = read.split_at(count);
        self.byte_after_an_earlier_copy = next.first().map(|byte| EarlierByte {
            position: from.saturating_add(u64::try_from(count).unwrap_or(u64::MAX)),
            byte: *byte,
        });
        Ok(self.history.extend(copied, output).is_ok())
    }

    fn fetch_a_far_match_byte<E: EarlierOutput>(
        &mut self,
        earlier: &mut E,
    ) -> Result<(), InputError> {
        if self.state < STATES_AFTER_A_LITERAL || self.match_byte().is_some() {
            return Ok(());
        }
        let Some(position) = self
            .produced
            .checked_sub(u64::from(self.reps[0]))
            .and_then(|after| after.checked_sub(1))
        else {
            return Ok(());
        };
        let mut read = [0u8; 1];
        if earlier.read(position, &mut read)? == EarlierRead::Read {
            let [byte] = read;
            self.byte_after_an_earlier_copy = Some(EarlierByte { position, byte });
        }
        Ok(())
    }

    fn match_byte(&self) -> Option<u8> {
        let distance = usize::try_from(self.reps[0]).ok()?;
        if let Some(byte) = self.history.back(distance) {
            return Some(byte);
        }
        let position = self
            .produced
            .checked_sub(u64::from(self.reps[0]))?
            .checked_sub(1)?;
        self.byte_after_an_earlier_copy
            .filter(|earlier| earlier.position == position)
            .map(|earlier| earlier.byte)
    }

    fn copied(&mut self, distance: u32, left: u32, count: usize) -> Option<LzmaStop> {
        self.advanced(count);
        self.not_from_literals(count);
        let left = left.saturating_sub(u32::try_from(count).unwrap_or(u32::MAX));
        if left == 0 {
            self.copy_left = None;
            return None;
        }
        self.copy_left = Some((distance, left));
        Some(LzmaStop::OutputFullInsideAMatch)
    }

    fn emit(&mut self, byte: u8, output: &mut Vec<u8>) -> Option<LzmaStop> {
        if self.history.push(byte, output).is_err() {
            return Some(self.stop(LzmaStop::HistoryOutgrown));
        }
        self.advanced(1);
        None
    }

    fn advanced(&mut self, count: usize) {
        let count = u64::try_from(count).unwrap_or(u64::MAX);
        self.produced = self.produced.saturating_add(count);
        self.since_dictionary_reset = self.since_dictionary_reset.saturating_add(count);
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]

    use std::io::Write as _;

    use lzma_rust2::{LzmaOptions, LzmaWriter};

    use debar_matching::WorkMeter;
    use debar_platform::input::InputError;

    use super::{EarlierOutput, EarlierRead, LzmaBounds, LzmaDecoder, LzmaProperties, LzmaStop};
    use crate::decoder_history::DecoderMemory;

    fn bounds() -> LzmaBounds {
        LzmaBounds {
            most_output: u64::MAX,
            history: DecoderMemory::of_its_own(1 << 20),
        }
    }

    #[test]
    fn decoding_into_a_lent_buffer_writes_the_stream_there_and_leaves_the_rest() {
        let body = body();
        let (properties, stream) = compressed(&body, false);
        let mut buffer = vec![0xa5; body.len() + 100];
        buffer[body.len()..].fill(0x5a);
        let mut decoder =
            LzmaDecoder::writing_into(properties, buffer, body.len(), WorkMeter::unlimited())
                .unwrap();
        let mut consumed = 0;
        loop {
            let mut scratch = Vec::new();
            let step = decoder
                .decode(&stream[consumed..], &mut scratch, 4096)
                .unwrap();
            consumed += step.consumed;
            let output_full = matches!(
                step.stop,
                LzmaStop::OutputFull | LzmaStop::OutputFullInsideAMatch
            );
            if !output_full || decoder.produced() == u64::try_from(body.len()).unwrap() {
                break;
            }
        }
        assert_eq!(decoder.produced(), u64::try_from(body.len()).unwrap());
        let mut scratch = Vec::new();
        assert_eq!(
            decoder
                .decode(&stream[consumed..], &mut scratch, 4096)
                .unwrap()
                .stop,
            LzmaStop::OutputFull
        );
        assert_eq!(scratch, Vec::<u8>::new());
        let buffer = decoder.into_buffer();
        assert_eq!(&buffer[..body.len()], &body[..]);
        assert!(buffer[body.len()..].iter().all(|byte| *byte == 0x5a));
    }

    #[test]
    fn a_buffer_shorter_than_the_output_is_handed_back() {
        let (properties, _) = compressed(b"short", false);
        let refused = LzmaDecoder::writing_into(properties, vec![7; 4], 5, WorkMeter::unlimited())
            .err()
            .unwrap();
        assert_eq!(refused, vec![7; 4]);
    }

    fn body() -> Vec<u8> {
        let mut body = Vec::new();
        for line in 0..4000u32 {
            body.extend_from_slice(
                format!("line {line} holds {}\n", line * 7919 % 1013).as_bytes(),
            );
        }
        body
    }

    fn compressed(body: &[u8], end_marker: bool) -> (LzmaProperties, Vec<u8>) {
        let mut options = LzmaOptions::with_preset(6);
        options.dict_size = 1 << 16;
        let mut writer = LzmaWriter::new_no_header(Vec::new(), &options, end_marker).unwrap();
        let properties = LzmaProperties::read(writer.props(), options.dict_size).unwrap();
        writer.write_all(body).unwrap();
        (properties, writer.finish().unwrap())
    }

    fn decoded_in_pieces(
        properties: LzmaProperties,
        stream: &[u8],
        piece: usize,
    ) -> (Vec<u8>, LzmaStop) {
        let mut decoder = LzmaDecoder::new(properties, bounds(), WorkMeter::unlimited()).unwrap();
        let mut output = Vec::new();
        let mut held = Vec::new();
        let mut fed = 0;
        loop {
            let end = (fed + piece).min(stream.len());
            held.extend_from_slice(&stream[fed..end]);
            fed = end;
            let result = decoder.decode(&held, &mut output, usize::MAX).unwrap();
            held.drain(..result.consumed);
            match result.stop {
                LzmaStop::InputShort if fed < stream.len() => {}
                stop => return (output, stop),
            }
        }
    }

    #[test]
    fn a_stream_with_an_end_marker_decodes_to_its_body_however_it_is_fed() {
        let body = body();
        let (properties, stream) = compressed(&body, true);
        for piece in [1, 7, 8192, stream.len()] {
            let (output, stop) = decoded_in_pieces(properties, &stream, piece);
            assert_eq!(stop, LzmaStop::EndMarker, "fed {piece} at a time");
            assert_eq!(output, body, "fed {piece} at a time");
        }
    }

    #[test]
    fn an_end_marker_leaving_the_range_coder_unfinished_is_told_apart() {
        let body = body();
        let (properties, mut stream) = compressed(&body, true);
        *stream.last_mut().unwrap() ^= 1;
        for piece in [1, 8192, stream.len()] {
            let (output, stop) = decoded_in_pieces(properties, &stream, piece);
            assert_eq!(stop, LzmaStop::EndMarkerUnfinished, "fed {piece} at a time");
            assert_eq!(output, body, "fed {piece} at a time");
        }
    }

    #[test]
    fn a_stream_without_an_end_marker_decodes_its_body_and_then_runs_short_of_input() {
        let body = body();
        let (properties, stream) = compressed(&body, false);
        let (output, stop) = decoded_in_pieces(properties, &stream, 8192);
        assert_eq!(stop, LzmaStop::InputShort);
        assert!(
            output.len() >= body.len() - 1
                && body.starts_with(&output[..body.len().min(output.len())])
        );
    }

    #[test]
    fn output_room_is_filled_exactly_and_decoding_resumes_inside_a_match() {
        let body = body();
        let (properties, stream) = compressed(&body, true);
        let mut decoder = LzmaDecoder::new(properties, bounds(), WorkMeter::unlimited()).unwrap();
        let mut output = Vec::new();
        let mut consumed = 0;
        loop {
            let before = output.len();
            let result = decoder
                .decode(&stream[consumed..], &mut output, 1000)
                .unwrap();
            consumed += result.consumed;
            match result.stop {
                LzmaStop::OutputFull | LzmaStop::OutputFullInsideAMatch => {
                    assert_eq!(output.len() - before, 1000);
                }
                LzmaStop::EndMarker => break,
                stop => panic!("stopped {stop:?}"),
            }
        }
        assert_eq!(output, body);
    }

    #[test]
    fn a_pass_begins_at_the_later_of_the_call_and_the_last_dictionary_boundary_crossed() {
        let body = body();
        let (properties, stream) = compressed(&body, true);
        let dictionary = u64::from(properties.dictionary);
        let mut decoder = LzmaDecoder::new(properties, bounds(), WorkMeter::unlimited()).unwrap();
        let mut output = Vec::new();
        let first = decoder.decode(&stream, &mut output, 70_000).unwrap();
        assert_eq!(decoder.produced(), 70_000);
        assert_eq!(decoder.pass_began_at(), dictionary);
        decoder
            .decode(&stream[first.consumed..], &mut output, 1_000)
            .unwrap();
        assert_eq!(decoder.produced(), 71_000);
        assert_eq!(decoder.pass_began_at(), 70_000);
    }

    #[test]
    fn output_full_inside_a_match_is_told_apart_from_output_full_after_a_symbol() {
        let run = vec![b'z'; 200];
        let (properties, stream) = compressed(&run, false);
        for (room, stop) in [
            (1, LzmaStop::OutputFull),
            (100, LzmaStop::OutputFullInsideAMatch),
        ] {
            let mut output = Vec::new();
            let decoded = LzmaDecoder::new(properties, bounds(), WorkMeter::unlimited())
                .unwrap()
                .decode(&stream, &mut output, room);
            assert_eq!(decoded.unwrap().stop, stop, "room {room}");
            assert_eq!(output, run[..room], "room {room}");
        }
    }

    #[test]
    fn a_stream_not_starting_with_a_zero_byte_is_corrupt() {
        let (properties, mut stream) = compressed(&body(), true);
        stream[0] = 1;
        let mut output = Vec::new();
        let decoded = LzmaDecoder::new(properties, bounds(), WorkMeter::unlimited())
            .unwrap()
            .decode(&stream, &mut output, usize::MAX);
        assert_eq!(decoded.unwrap().stop, LzmaStop::Corrupt);
        assert_eq!(output, Vec::<u8>::new());
    }

    #[test]
    fn a_first_byte_is_checked_before_the_rest_of_the_start_arrives() {
        let (properties, _) = compressed(&body(), true);
        for (start, stop) in [
            (&[1u8][..], LzmaStop::Corrupt),
            (&[1, 0], LzmaStop::Corrupt),
            (&[0], LzmaStop::InputShort),
            (&[], LzmaStop::InputShort),
        ] {
            let mut output = Vec::new();
            let decoded = LzmaDecoder::new(properties, bounds(), WorkMeter::unlimited())
                .unwrap()
                .decode(start, &mut output, usize::MAX);
            assert_eq!(decoded.unwrap().stop, stop, "{start:?}");
        }
    }

    struct OutputSoFar {
        kept: Vec<u8>,
        reads: usize,
    }

    impl EarlierOutput for OutputSoFar {
        fn read(&mut self, position: u64, into: &mut [u8]) -> Result<EarlierRead, InputError> {
            let from = usize::try_from(position).unwrap();
            let Some(kept) = self.kept.get(from..from + into.len()) else {
                return Ok(EarlierRead::NotKept);
            };
            into.copy_from_slice(kept);
            self.reads += 1;
            Ok(EarlierRead::Read)
        }
    }

    fn far_apart() -> Vec<u8> {
        let mut state = 0x2545_f491_u32;
        let mut random = || {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state.to_le_bytes()[0]
        };
        let first: Vec<u8> = (0..20_000).map(|_| random()).collect();
        let mut body = first.clone();
        for start in (0..19_000).step_by(1_900) {
            body.extend_from_slice(&first[start..start + 300]);
            body.push(random());
        }
        body
    }

    fn recent() -> LzmaBounds {
        LzmaBounds {
            most_output: u64::MAX,
            history: DecoderMemory::of_its_own(4096),
        }
    }

    #[test]
    fn matches_beyond_the_recent_output_are_read_from_the_earlier_output() {
        let body = far_apart();
        let (properties, stream) = compressed(&body, true);
        let mut decoder = LzmaDecoder::new(properties, recent(), WorkMeter::unlimited()).unwrap();
        let mut output_so_far = OutputSoFar {
            kept: Vec::new(),
            reads: 0,
        };
        let mut consumed = 0;
        loop {
            let mut fresh = Vec::new();
            let step = decoder
                .decode_reading_back(&stream[consumed..], &mut fresh, 1000, &mut output_so_far)
                .unwrap();
            consumed += step.consumed;
            output_so_far.kept.extend_from_slice(&fresh);
            match step.stop {
                LzmaStop::OutputFull | LzmaStop::OutputFullInsideAMatch => {}
                ended => {
                    assert_eq!(ended, LzmaStop::EndMarker);
                    break;
                }
            }
        }
        assert_eq!(output_so_far.kept, body);
        assert!(output_so_far.reads >= 10, "{} reads", output_so_far.reads);
        assert_eq!(decoder.history_bytes(), 4096);
    }

    #[test]
    fn without_earlier_output_a_match_beyond_the_recent_output_outgrows_the_history() {
        let body = far_apart();
        let (properties, stream) = compressed(&body, true);
        let mut decoder = LzmaDecoder::new(properties, recent(), WorkMeter::unlimited()).unwrap();
        let mut output = Vec::new();
        let stopped = decoder
            .decode(&stream, &mut output, usize::MAX)
            .unwrap()
            .stop;
        assert_eq!(stopped, LzmaStop::HistoryOutgrown);
        assert_eq!(output, body[..20_000]);
    }
}
