use crate::lzma_range_coder::{BitCoder, Learning};

const PROBABILITY_START: u16 = 1024;
const STATES: usize = 12;
const LARGEST_POSITION_STATES: usize = 16;
const CONTEXTS: usize = STATES * LARGEST_POSITION_STATES;
const LITERAL_PROBABILITIES: usize = 0x300;
const LARGEST_LITERAL_STATE_BITS: u32 = 12;
const LOW_LENGTH_BITS: u32 = 3;
const MIDDLE_LENGTH_BITS: u32 = 3;
const HIGH_LENGTH_BITS: u32 = 8;
const LOW_LENGTHS: u32 = 1 << LOW_LENGTH_BITS;
const MIDDLE_LENGTHS: u32 = 1 << MIDDLE_LENGTH_BITS;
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
const LITERAL_CONTEXT_BYTES: usize = 1;
const SMALLEST_CHECKED_DICTIONARY: u64 = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LzmaProperties {
    literal_context_bits: u32,
    literal_position_bits: u32,
    position_bits: u32,
    pub dictionary: u32,
}

impl LzmaProperties {
    const LARGEST_COMBINED: u8 = 224;

    fn literal_probabilities(self) -> usize {
        let literal_state_bits = self
            .literal_context_bits
            .saturating_add(self.literal_position_bits)
            .min(LARGEST_LITERAL_STATE_BITS);
        LITERAL_PROBABILITIES.saturating_mul(1usize << literal_state_bits)
    }

    #[must_use]
    pub fn probability_bytes(self) -> u64 {
        let count = FIXED_PROBABILITIES.saturating_add(self.literal_probabilities());
        u64::try_from(count.saturating_mul(std::mem::size_of::<u16>())).unwrap_or(u64::MAX)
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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LzmaStop {
    OutputFull,
    InputShort,
    EndMarker,
    Corrupt,
    HistoryOutgrown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LzmaBounds {
    pub most_output: u64,
    pub largest_history: u64,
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
enum Symbol {
    Literal(u8),
    ShortRep,
    Match { length: u32, distance: u32 },
    Rep { length: u32, which: usize },
    EndMarker,
}

struct Probabilities {
    is_match: Vec<u16>,
    is_rep: Vec<u16>,
    is_rep_g0: Vec<u16>,
    is_rep_g1: Vec<u16>,
    is_rep_g2: Vec<u16>,
    is_rep0_long: Vec<u16>,
    literals: Vec<u16>,
    slots: Vec<u16>,
    modelled_distances: Vec<u16>,
    align: Vec<u16>,
    match_lengths: LengthProbabilities,
    rep_lengths: LengthProbabilities,
}

struct LengthProbabilities {
    choice: u16,
    second_choice: u16,
    low: Vec<u16>,
    middle: Vec<u16>,
    high: Vec<u16>,
}

fn probabilities(count: usize) -> Option<Vec<u16>> {
    let mut table = Vec::new();
    table.try_reserve_exact(count).ok()?;
    table.resize(count, PROBABILITY_START);
    Some(table)
}

const LENGTH_PROBABILITIES: usize = (LARGEST_POSITION_STATES << LOW_LENGTH_BITS)
    + (LARGEST_POSITION_STATES << MIDDLE_LENGTH_BITS)
    + (1 << HIGH_LENGTH_BITS);
const FIXED_PROBABILITIES: usize = 2 * CONTEXTS
    + 4 * STATES
    + (LENGTH_STATES << SLOT_BITS)
    + MODELLED_DISTANCE_PROBABILITIES
    + (1 << ALIGN_BITS)
    + 2 * LENGTH_PROBABILITIES;

impl LengthProbabilities {
    fn new() -> Option<Self> {
        Some(Self {
            choice: PROBABILITY_START,
            second_choice: PROBABILITY_START,
            low: probabilities(LARGEST_POSITION_STATES << LOW_LENGTH_BITS)?,
            middle: probabilities(LARGEST_POSITION_STATES << MIDDLE_LENGTH_BITS)?,
            high: probabilities(1 << HIGH_LENGTH_BITS)?,
        })
    }

    fn length(&mut self, coder: &mut BitCoder<'_>, position_state: usize) -> Option<u32> {
        if coder.bit(&mut self.choice)? == 0 {
            let base = position_state.checked_shl(LOW_LENGTH_BITS)?;
            return coder.tree(self.low.get_mut(base..)?, LOW_LENGTH_BITS);
        }
        if coder.bit(&mut self.second_choice)? == 0 {
            let base = position_state.checked_shl(MIDDLE_LENGTH_BITS)?;
            let middle = coder.tree(self.middle.get_mut(base..)?, MIDDLE_LENGTH_BITS)?;
            return LOW_LENGTHS.checked_add(middle);
        }
        let high = coder.tree(&mut self.high, HIGH_LENGTH_BITS)?;
        LOW_LENGTHS.checked_add(MIDDLE_LENGTHS)?.checked_add(high)
    }
}

impl Probabilities {
    fn new(properties: LzmaProperties) -> Option<Self> {
        Some(Self {
            is_match: probabilities(CONTEXTS)?,
            is_rep: probabilities(STATES)?,
            is_rep_g0: probabilities(STATES)?,
            is_rep_g1: probabilities(STATES)?,
            is_rep_g2: probabilities(STATES)?,
            is_rep0_long: probabilities(CONTEXTS)?,
            literals: probabilities(properties.literal_probabilities())?,
            slots: probabilities(LENGTH_STATES << SLOT_BITS)?,
            modelled_distances: probabilities(MODELLED_DISTANCE_PROBABILITIES)?,
            align: probabilities(1 << ALIGN_BITS)?,
            match_lengths: LengthProbabilities::new()?,
            rep_lengths: LengthProbabilities::new()?,
        })
    }
}

struct History {
    bytes: Vec<u8>,
    reach: usize,
    next: usize,
    held: usize,
}

impl History {
    fn allocated(reach: usize) -> Option<Self> {
        let size = reach.max(LITERAL_CONTEXT_BYTES);
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(size).ok()?;
        bytes.resize(size, 0);
        Some(Self {
            bytes,
            reach,
            next: 0,
            held: 0,
        })
    }

    fn lent(bytes: Vec<u8>, reach: usize) -> Result<Self, Vec<u8>> {
        if bytes.is_empty() || reach > bytes.len() {
            return Err(bytes);
        }
        Ok(Self {
            bytes,
            reach,
            next: 0,
            held: 0,
        })
    }

    fn reaches(&self, distance: u32) -> bool {
        usize::try_from(distance).is_ok_and(|distance| distance < self.reach.min(self.held))
    }

    fn back(&self, distance: u32) -> Option<u8> {
        let distance = usize::try_from(distance).ok()?;
        if distance >= self.held {
            return None;
        }
        let at = self
            .next
            .checked_add(self.bytes.len())?
            .checked_sub(1)?
            .checked_sub(distance)?
            .checked_rem(self.bytes.len())?;
        self.bytes.get(at).copied()
    }

    fn push(&mut self, byte: u8) {
        if let Some(slot) = self.bytes.get_mut(self.next) {
            *slot = byte;
        }
        self.next = self
            .next
            .saturating_add(1)
            .checked_rem(self.bytes.len())
            .unwrap_or(0);
        self.held = self.held.saturating_add(1).min(self.bytes.len());
    }
}

pub struct LzmaDecoder {
    properties: LzmaProperties,
    probabilities: Probabilities,
    range: u32,
    code: u32,
    started: bool,
    state: usize,
    reps: [u32; 4],
    history: History,
    produced: u64,
    copy_left: Option<(u32, u32)>,
    stopped: Option<LzmaStop>,
    pass_began_at: u64,
    pass_ends_after_the_symbol: bool,
    holding_input: bool,
    output_ends_at: Option<u64>,
}

impl LzmaDecoder {
    pub fn new(
        properties: LzmaProperties,
        bounds: LzmaBounds,
    ) -> Result<Self, HistoryNotAllocated> {
        let reach = u64::from(properties.dictionary)
            .max(SMALLEST_CHECKED_DICTIONARY)
            .min(bounds.most_output)
            .min(bounds.largest_history);
        let history = usize::try_from(reach)
            .ok()
            .and_then(History::allocated)
            .ok_or(HistoryNotAllocated { bytes: reach })?;
        Self::with_history(properties, history).ok_or(HistoryNotAllocated {
            bytes: properties.probability_bytes(),
        })
    }

    pub fn writing_into(
        properties: LzmaProperties,
        buffer: Vec<u8>,
        output_length: usize,
    ) -> Result<Self, Vec<u8>> {
        let history = History::lent(buffer, output_length)?;
        let Some(probabilities) = Probabilities::new(properties) else {
            return Err(history.bytes);
        };
        let mut decoder = Self::with_parts(properties, probabilities, history);
        decoder.output_ends_at = u64::try_from(output_length).ok();
        Ok(decoder)
    }

    #[must_use]
    pub fn into_buffer(self) -> Vec<u8> {
        self.history.bytes
    }

    fn with_history(properties: LzmaProperties, history: History) -> Option<Self> {
        Some(Self::with_parts(
            properties,
            Probabilities::new(properties)?,
            history,
        ))
    }

    fn with_parts(
        properties: LzmaProperties,
        probabilities: Probabilities,
        history: History,
    ) -> Self {
        Self {
            properties,
            probabilities,
            range: u32::MAX,
            code: 0,
            started: false,
            state: 0,
            reps: [0; 4],
            history,
            produced: 0,
            copy_left: None,
            stopped: None,
            pass_began_at: 0,
            pass_ends_after_the_symbol: false,
            holding_input: false,
            output_ends_at: None,
        }
    }

    #[must_use]
    pub const fn history_bytes(&self) -> usize {
        self.history.reach
    }

    pub fn decode(&mut self, input: &[u8], output: &mut Vec<u8>, room: usize) -> LzmaDecoded {
        let mut consumed = 0usize;
        let stop = self.decode_into(input, &mut consumed, output, room);
        LzmaDecoded { consumed, stop }
    }

    fn decode_into(
        &mut self,
        input: &[u8],
        consumed: &mut usize,
        output: &mut Vec<u8>,
        room: usize,
    ) -> LzmaStop {
        if let Some(stop) = self.stopped {
            return stop;
        }
        self.pass_began_at = self.produced;
        if !self.started {
            match input.first() {
                None => return LzmaStop::InputShort,
                Some(0) => {}
                Some(_) => return self.stop(LzmaStop::Corrupt),
            }
            let Some(&[_, c0, c1, c2, c3]) = input.get(..RANGE_CODER_START_BYTES) else {
                return LzmaStop::InputShort;
            };
            self.code = u32::from_be_bytes([c0, c1, c2, c3]);
            self.started = true;
            *consumed = RANGE_CODER_START_BYTES;
        }
        let room = match self.output_ends_at {
            Some(end) => {
                room.min(usize::try_from(end.saturating_sub(self.produced)).unwrap_or(usize::MAX))
            }
            None => room,
        };
        let limit = output.len().saturating_add(room);
        let mut completing_held_input = std::mem::take(&mut self.holding_input);
        loop {
            if let Some(stop) = self.copy(output, limit) {
                return stop;
            }
            if std::mem::take(&mut self.pass_ends_after_the_symbol) {
                self.pass_began_at = self.produced;
            }
            if output.len() >= limit {
                return LzmaStop::OutputFull;
            }
            let unread = input.get(*consumed..).unwrap_or_default();
            let near_the_end = unread.len() < LONGEST_SYMBOL_INPUT;
            if near_the_end && !self.symbol_fits(unread) {
                self.holding_input = !unread.is_empty();
                return LzmaStop::InputShort;
            }
            let alone = near_the_end || std::mem::take(&mut completing_held_input);
            if alone {
                self.pass_began_at = self.produced;
            }
            let mut coder = BitCoder::new(self.range, self.code, unread, Learning::Learn);
            let Some(symbol) = self.normalised_symbol(&mut coder) else {
                return LzmaStop::InputShort;
            };
            let (range, code, read) = coder.finish();
            self.range = range;
            self.code = code;
            *consumed = consumed.saturating_add(read);
            if let Some(stop) = self.apply(symbol, output) {
                return stop;
            }
            self.pass_ends_after_the_symbol = alone;
        }
    }

    #[must_use]
    pub const fn produced(&self) -> u64 {
        self.produced
    }

    #[must_use]
    pub const fn pass_began_at(&self) -> u64 {
        self.pass_began_at
    }

    fn checked_dictionary(&self) -> u64 {
        u64::from(self.properties.dictionary).max(SMALLEST_CHECKED_DICTIONARY)
    }

    fn stop(&mut self, stop: LzmaStop) -> LzmaStop {
        self.stopped = Some(stop);
        stop
    }

    fn symbol_fits(&mut self, unread: &[u8]) -> bool {
        let mut coder = BitCoder::new(self.range, self.code, unread, Learning::Look);
        self.normalised_symbol(&mut coder).is_some()
    }

    fn normalised_symbol(&mut self, coder: &mut BitCoder<'_>) -> Option<Symbol> {
        let symbol = self.read_symbol(coder)?;
        coder.normalised_after_the_symbol().then_some(symbol)
    }

    fn position_state(&self) -> usize {
        let mask = 1u64
            .checked_shl(self.properties.position_bits)
            .map_or(0, |states| states.saturating_sub(1));
        usize::try_from(self.produced & mask).unwrap_or(0)
    }

    fn read_symbol(&mut self, coder: &mut BitCoder<'_>) -> Option<Symbol> {
        let position_state = self.position_state();
        let state = self.state;
        let at = state
            .checked_mul(LARGEST_POSITION_STATES)?
            .checked_add(position_state)?;
        if coder.bit(self.probabilities.is_match.get_mut(at)?)? == 0 {
            return self.read_literal(coder).map(Symbol::Literal);
        }
        let probabilities = &mut self.probabilities;
        if coder.bit(probabilities.is_rep.get_mut(state)?)? == 0 {
            let length = probabilities.match_lengths.length(coder, position_state)?;
            let distance = Self::read_distance(probabilities, coder, length)?;
            if distance == END_MARKER_DISTANCE {
                return Some(Symbol::EndMarker);
            }
            return Some(Symbol::Match {
                length: length.checked_add(SHORTEST_MATCH)?,
                distance,
            });
        }
        let which = if coder.bit(probabilities.is_rep_g0.get_mut(state)?)? == 0 {
            if coder.bit(probabilities.is_rep0_long.get_mut(at)?)? == 0 {
                return Some(Symbol::ShortRep);
            }
            0
        } else if coder.bit(probabilities.is_rep_g1.get_mut(state)?)? == 0 {
            1
        } else if coder.bit(probabilities.is_rep_g2.get_mut(state)?)? == 0 {
            2
        } else {
            3
        };
        let length = probabilities.rep_lengths.length(coder, position_state)?;
        Some(Symbol::Rep {
            length: length.checked_add(SHORTEST_MATCH)?,
            which,
        })
    }

    fn read_literal(&mut self, coder: &mut BitCoder<'_>) -> Option<u8> {
        let previous = usize::from(self.history.back(0).unwrap_or(0));
        let position_mask = 1u64
            .checked_shl(self.properties.literal_position_bits)?
            .checked_sub(1)?;
        let position = usize::try_from(self.produced & position_mask).ok()?;
        let context_bits = self.properties.literal_context_bits;
        let literal_state = position.checked_shl(context_bits)?.checked_add(
            previous
                .checked_shr(8u32.checked_sub(context_bits)?)
                .unwrap_or(0),
        )?;
        let base = literal_state.checked_mul(LITERAL_PROBABILITIES)?;
        let match_byte = if self.state >= STATES_AFTER_A_LITERAL {
            Some(usize::from(self.history.back(self.reps[0])?))
        } else {
            None
        };
        let probabilities = self.probabilities.literals.get_mut(base..)?;
        let mut symbol = 1usize;
        if let Some(mut match_byte) = match_byte {
            while symbol < 0x100 {
                let match_bit = (match_byte >> 7) & 1;
                match_byte <<= 1;
                let at = match_bit
                    .checked_add(1)?
                    .checked_shl(8)?
                    .checked_add(symbol)?;
                let bit = usize::try_from(coder.bit(probabilities.get_mut(at)?)?).ok()?;
                symbol = symbol.checked_shl(1)? | bit;
                if match_bit != bit {
                    break;
                }
            }
        }
        while symbol < 0x100 {
            let bit = usize::try_from(coder.bit(probabilities.get_mut(symbol)?)?).ok()?;
            symbol = symbol.checked_shl(1)? | bit;
        }
        u8::try_from(symbol.checked_sub(0x100)?).ok()
    }

    fn read_distance(
        probabilities: &mut Probabilities,
        coder: &mut BitCoder<'_>,
        length: u32,
    ) -> Option<u32> {
        let length_state = usize::try_from(length)
            .ok()?
            .min(LENGTH_STATES.checked_sub(1)?);
        let slots = probabilities
            .slots
            .get_mut(length_state.checked_shl(SLOT_BITS)?..)?;
        let slot = coder.tree(slots, SLOT_BITS)?;
        if slot < FIRST_MODELLED_SLOT {
            return Some(slot);
        }
        let direct_bits = (slot >> 1).checked_sub(1)?;
        let base = (2 | (slot & 1)).checked_shl(direct_bits)?;
        if slot < FIRST_DIRECT_SLOT {
            let at = usize::try_from(base.checked_sub(slot)?).ok()?;
            let modelled = probabilities.modelled_distances.get_mut(at..)?;
            return base.checked_add(coder.reverse_tree(modelled, direct_bits)?);
        }
        let direct = coder.direct_bits(direct_bits.checked_sub(ALIGN_BITS)?)?;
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
                self.emit(byte, output);
                None
            }
            Symbol::EndMarker => Some(self.stop(LzmaStop::EndMarker)),
            Symbol::Match { length, distance } => {
                self.reps = [distance, self.reps[0], self.reps[1], self.reps[2]];
                self.state = if after_literal { 7 } else { 10 };
                self.start_copy(length)
            }
            Symbol::ShortRep => {
                if self.produced == 0 {
                    return Some(self.stop(LzmaStop::Corrupt));
                }
                self.state = if after_literal { 9 } else { 11 };
                self.start_copy(1)
            }
            Symbol::Rep { length, which } => {
                if self.produced == 0 {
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
        let reachable = self.produced.min(self.checked_dictionary());
        if u64::from(distance) >= reachable {
            return Some(self.stop(LzmaStop::Corrupt));
        }
        if !self.history.reaches(distance) {
            return Some(self.stop(LzmaStop::HistoryOutgrown));
        }
        self.copy_left = Some((distance, length));
        None
    }

    fn copy(&mut self, output: &mut Vec<u8>, limit: usize) -> Option<LzmaStop> {
        while let Some((distance, left)) = self.copy_left {
            if left == 0 {
                self.copy_left = None;
                break;
            }
            if output.len() >= limit {
                return Some(LzmaStop::OutputFull);
            }
            let byte = self.history.back(distance)?;
            self.emit(byte, output);
            self.copy_left = Some((distance, left.saturating_sub(1)));
        }
        None
    }

    fn emit(&mut self, byte: u8, output: &mut Vec<u8>) {
        self.history.push(byte);
        self.produced = self.produced.saturating_add(1);
        output.push(byte);
        if self.produced.checked_rem(self.checked_dictionary()) == Some(0) {
            self.pass_began_at = self.produced;
        }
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

    use super::{LzmaBounds, LzmaDecoder, LzmaProperties, LzmaStop};

    const BOUNDS: LzmaBounds = LzmaBounds {
        most_output: u64::MAX,
        largest_history: 1 << 20,
    };

    #[test]
    fn decoding_into_a_lent_buffer_writes_the_stream_there_and_leaves_the_rest() {
        let body = body();
        let (properties, stream) = compressed(&body, false);
        let mut buffer = vec![0xa5; body.len() + 100];
        buffer[body.len()..].fill(0x5a);
        let mut decoder = LzmaDecoder::writing_into(properties, buffer, body.len()).unwrap();
        let mut consumed = 0;
        loop {
            let mut scratch = Vec::new();
            let step = decoder.decode(&stream[consumed..], &mut scratch, 4096);
            consumed += step.consumed;
            if step.stop != LzmaStop::OutputFull
                || decoder.produced() == u64::try_from(body.len()).unwrap()
            {
                break;
            }
        }
        assert_eq!(decoder.produced(), u64::try_from(body.len()).unwrap());
        let mut scratch = Vec::new();
        assert_eq!(
            decoder.decode(&stream[consumed..], &mut scratch, 4096).stop,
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
        let refused = LzmaDecoder::writing_into(properties, vec![7; 4], 5)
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
        let mut decoder = LzmaDecoder::new(properties, BOUNDS).unwrap();
        let mut output = Vec::new();
        let mut held = Vec::new();
        let mut fed = 0;
        loop {
            let end = (fed + piece).min(stream.len());
            held.extend_from_slice(&stream[fed..end]);
            fed = end;
            let result = decoder.decode(&held, &mut output, usize::MAX);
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
        let mut decoder = LzmaDecoder::new(properties, BOUNDS).unwrap();
        let mut output = Vec::new();
        let mut consumed = 0;
        loop {
            let before = output.len();
            let result = decoder.decode(&stream[consumed..], &mut output, 1000);
            consumed += result.consumed;
            match result.stop {
                LzmaStop::OutputFull => assert_eq!(output.len() - before, 1000),
                LzmaStop::EndMarker => break,
                stop => panic!("stopped {stop:?}"),
            }
        }
        assert_eq!(output, body);
    }

    #[test]
    fn a_stream_not_starting_with_a_zero_byte_is_corrupt() {
        let (properties, mut stream) = compressed(&body(), true);
        stream[0] = 1;
        let mut output = Vec::new();
        let decoded =
            LzmaDecoder::new(properties, BOUNDS)
                .unwrap()
                .decode(&stream, &mut output, usize::MAX);
        assert_eq!(decoded.stop, LzmaStop::Corrupt);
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
            let decoded = LzmaDecoder::new(properties, BOUNDS).unwrap().decode(
                start,
                &mut output,
                usize::MAX,
            );
            assert_eq!(decoded.stop, stop, "{start:?}");
        }
    }
}
