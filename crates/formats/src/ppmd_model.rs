use super::ppmd_units::{
    STATE_BYTES, Steps, Stop, UNIT_BYTES, UnitArea, low_8, low_16, moved, record, record_mut,
    set_u8, set_u16, set_u32, u8_at, u16_at,
};

pub const BINARY_SCALE: u32 = 1 << 14;
const SYMBOLS: u32 = 256;
const LARGEST_FREQUENCY: u32 = 124;
const INTERVAL_BITS: u32 = 7;
const PERIOD_BITS: u32 = 7;
const SEE_ROWS: usize = 25;
const SEE_COLUMNS: usize = 16;
const BINARY_ROWS: usize = 128;
const BINARY_COLUMNS: usize = 64;
const BINARY_COLUMNS_IN_A_ROW: u32 = 64;
const LONGEST_SUFFIX_CHAIN: usize = 64;
const EXPONENTIAL_ESCAPES: [u8; 16] = [25, 14, 9, 7, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2];
const INITIAL_BINARY_ESCAPES: [u16; 8] = [
    0x3CDD, 0x1F3F, 0x59BF, 0x48F3, 0x64A1, 0x5ABC, 0x6632, 0x6051,
];
const STEPS_FOR_A_STATE_CODED: u32 = 2;
const STEPS_FOR_A_STATE_CODED_AFTER_AN_ESCAPE: u32 = 2;
const STEPS_FOR_AN_ESCAPE: u32 = 75;
const STEPS_FOR_A_CONTEXT_VISITED: u32 = 10;
const STEPS_FOR_A_CONTEXT_WIDENED: u32 = 30;
const STEPS_FOR_A_CONTEXT_CREATED: u32 = 20;
const STEPS_FOR_A_SEARCH: u32 = 5;
const RESTART_STEPS: u32 = 15_000;
const SUMMED_FREQUENCY_FIELD: u32 = 2;
const STATS_FIELD: u32 = 4;
const SUFFIX_FIELD: u32 = 8;
const ONE_STATE_FIELD: u32 = 2;
const FREQUENCY_FIELD: u32 = 1;
const SUCCESSOR_FIELD: u32 = 2;
const STATE_SIZE: usize = 6;
const WORD_BYTES: usize = 4;
const UNIT_SIZE: usize = 12;
const STATES_WALKED_TOGETHER: usize = 4;
const STATES_IN_A_GROUP: usize = 8;
const GROUPS_IN_A_CONTEXT: usize = 32;
const EVERY_SYMBOL_UNMASKED: Mask = [u8::MAX; 256];

pub type Mask = [u8; 256];
pub type StateRecord = [u8; STATE_SIZE];

pub enum Choice {
    Found(usize),
    Escaped,
}

pub struct UnmaskedStates<'h> {
    pub states: &'h [StateRecord],
    pub mask: &'h Mask,
    of_the_groups: [u16; GROUPS_IN_A_CONTEXT],
    pub frequencies: u32,
    pub total: u32,
}

pub struct UnmaskedState {
    pub index: usize,
    pub below: u32,
    pub frequency: u32,
}

impl<'h> UnmaskedStates<'h> {
    #[inline]
    fn of(states: &'h [StateRecord], mask: &'h Mask, escape: u32) -> Self {
        let mut of_the_groups = [0u16; GROUPS_IN_A_CONTEXT];
        let mut frequencies = 0u32;
        let (groups, rest) = states.as_chunks::<STATES_IN_A_GROUP>();
        for (group, slot) in groups.iter().zip(&mut of_the_groups) {
            let of_the_group = unmasked_frequencies(group, mask);
            *slot = low_16(of_the_group);
            frequencies = frequencies.wrapping_add(of_the_group);
        }
        frequencies = frequencies.wrapping_add(unmasked_frequencies(rest, mask));
        Self {
            states,
            mask,
            of_the_groups,
            frequencies,
            total: frequencies.wrapping_add(escape),
        }
    }

    #[inline]
    pub fn holding(&self, threshold: u32) -> Option<UnmaskedState> {
        let (groups, _) = self.states.as_chunks::<STATES_IN_A_GROUP>();
        let mut left = threshold;
        let mut index = 0usize;
        for (_, of_the_group) in groups.iter().zip(&self.of_the_groups) {
            let frequencies = u32::from(*of_the_group);
            if left < frequencies {
                break;
            }
            left = left.wrapping_sub(frequencies);
            index = index.wrapping_add(STATES_IN_A_GROUP);
        }
        for state in self.states.get(index..)? {
            let frequency = unmasked_frequency(*state, self.mask);
            if left < frequency {
                return Some(UnmaskedState {
                    index,
                    below: threshold.wrapping_sub(left),
                    frequency,
                });
            }
            left = left.wrapping_sub(frequency);
            index = index.wrapping_add(1);
        }
        None
    }
}

pub trait SymbolCoding: Steps {
    fn one_of_two(&mut self, symbol: u8, probability: u32) -> Result<bool, Stop>;

    fn among_all(&mut self, states: &[StateRecord], total: u32) -> Result<Choice, Stop>;

    fn among_the_unmasked(&mut self, unmasked: &UnmaskedStates<'_>) -> Result<Choice, Stop>;

    fn after_an_escape(&mut self) -> Result<(), Stop>;
}

#[derive(Clone, Copy)]
struct Context {
    count: u32,
    summed: u32,
    first_state: u32,
    suffix: u32,
}

impl Context {
    #[inline]
    fn read(heap: &[u8], at: u32) -> Result<Self, Stop> {
        let bytes = record::<UNIT_SIZE>(heap, at)?;
        let words = bytes.as_chunks::<WORD_BYTES>().0;
        let [counts, first_state, suffix] =
            *<&[[u8; WORD_BYTES]; 3]>::try_from(words).map_err(|_| Stop::Broken)?;
        let counts = u32::from_le_bytes(counts);
        Ok(Self {
            count: counts & u32::from(u16::MAX),
            summed: counts >> u16::BITS,
            first_state: u32::from_le_bytes(first_state),
            suffix: u32::from_le_bytes(suffix),
        })
    }

    #[inline]
    fn only_state(self) -> State {
        let [symbol, frequency] = low_16(self.summed).to_le_bytes();
        State {
            symbol,
            frequency: u32::from(frequency),
            successor: self.first_state,
        }
    }
}

#[derive(Clone, Copy)]
struct State {
    symbol: u8,
    frequency: u32,
    successor: u32,
}

impl State {
    #[inline]
    fn read(heap: &[u8], at: u32) -> Result<Self, Stop> {
        record::<STATE_SIZE>(heap, at).copied().map(Self::of)
    }

    #[inline]
    fn of(bytes: StateRecord) -> Self {
        let [symbol, frequency, successor @ ..] = bytes;
        Self {
            symbol,
            frequency: u32::from(frequency),
            successor: u32::from_le_bytes(successor),
        }
    }

    #[inline]
    fn write(self, heap: &mut [u8], at: u32) -> Result<(), Stop> {
        *record_mut::<STATE_SIZE>(heap, at)? = self.bytes();
        Ok(())
    }

    #[inline]
    fn bytes(self) -> StateRecord {
        let [s0, s1, s2, s3] = self.successor.to_le_bytes();
        [self.symbol, low_8(self.frequency), s0, s1, s2, s3]
    }
}

struct Room {
    first_state: u32,
    summed: u32,
}

#[derive(Clone, Copy)]
struct Raised {
    state: u32,
    above: u32,
}

#[derive(Clone, Copy)]
struct Chain {
    lowest: u32,
    highest: u32,
}

#[derive(Clone, Copy, Default)]
struct See {
    summed: u16,
    shift: u8,
    count: u8,
}

impl See {
    fn updated(&mut self) {
        if u32::from(self.shift) < PERIOD_BITS {
            self.count = self.count.wrapping_sub(1);
            if self.count == 0 {
                self.summed = self.summed.wrapping_shl(1);
                self.count = low_8(3u32.wrapping_shl(u32::from(self.shift)));
                self.shift = self.shift.wrapping_add(1);
            }
        }
    }
}

pub struct PpmdModel {
    units: UnitArea,
    max_order: u32,
    min_context: u32,
    max_context: u32,
    found_state: u32,
    found_symbol: u8,
    order_fall: u32,
    initial_escape: u32,
    previous_success: u32,
    high_bits_flag: u32,
    run_length: i32,
    initial_run_length: i32,
    see: [See; SEE_ROWS * SEE_COLUMNS],
    binary: [u16; BINARY_ROWS * BINARY_COLUMNS],
    see_row_of_stats: [u8; 256],
    binary_column_of_stats: [u8; 256],
    waiting: [u32; LONGEST_SUFFIX_CHAIN],
}

impl PpmdModel {
    pub fn new(size: u32) -> Self {
        let mut see_row_of_stats = [0u8; 256];
        let mut row = 0u8;
        let mut left_in_the_row = 1u8;
        for (count, slot) in see_row_of_stats.iter_mut().enumerate() {
            if count < 3 {
                *slot = u8::try_from(count).unwrap_or(0);
                row = 3;
                continue;
            }
            *slot = row;
            left_in_the_row = left_in_the_row.wrapping_sub(1);
            if left_in_the_row == 0 {
                row = row.wrapping_add(1);
                left_in_the_row = row.wrapping_sub(2);
            }
        }
        let mut binary_column_of_stats = [6u8; 256];
        for (count, slot) in binary_column_of_stats.iter_mut().enumerate().take(11) {
            *slot = match count {
                0 => 0,
                1 => 2,
                _ => 4,
            };
        }
        Self {
            units: UnitArea::new(size),
            max_order: 0,
            min_context: 0,
            max_context: 0,
            found_state: 0,
            found_symbol: 0,
            order_fall: 0,
            initial_escape: 0,
            previous_success: 0,
            high_bits_flag: 0,
            run_length: 0,
            initial_run_length: 0,
            see: [See::default(); SEE_ROWS * SEE_COLUMNS],
            binary: [0; BINARY_ROWS * BINARY_COLUMNS],
            see_row_of_stats,
            binary_column_of_stats,
            waiting: [0; LONGEST_SUFFIX_CHAIN],
        }
    }

    pub fn started<S: Steps>(
        &mut self,
        heap: &mut [u8],
        max_order: u32,
        steps: &mut S,
    ) -> Result<(), Stop> {
        self.max_order = max_order;
        self.restarted(heap, steps)
    }

    #[inline]
    pub fn coded<C: SymbolCoding>(
        &mut self,
        heap: &mut [u8],
        coding: &mut C,
    ) -> Result<Option<u8>, Stop> {
        let context = Context::read(heap, self.min_context)?;
        let found = if context.count == 1 {
            self.binary_coded(heap, context, coding)?
        } else {
            self.first_coded(heap, context, coding)?
        };
        let Some(found) = found else {
            return self.coded_after_an_escape(heap, context, coding);
        };
        if self.order_fall == 0 && found.successor >= self.units.units_start() {
            self.min_context = found.successor;
            self.max_context = found.successor;
        } else {
            self.updated(heap, context.suffix, coding)?;
        }
        Ok(Some(found.symbol))
    }

    #[inline]
    fn first_coded<C: SymbolCoding>(
        &mut self,
        heap: &mut [u8],
        context: Context,
        coding: &mut C,
    ) -> Result<Option<State>, Stop> {
        coding.take(context.count.wrapping_mul(STEPS_FOR_A_STATE_CODED))?;
        let states = states_mut(heap, context.first_state, context.count)?;
        let Choice::Found(index) = coding.among_all(states, context.summed)? else {
            self.previous_success = 0;
            self.high_bits_flag = high_bits_flag_3(self.found_symbol);
            return Ok(None);
        };
        let state = states.get_mut(index).ok_or(Stop::Broken)?;
        let found = State::of(*state);
        let raised = state[1].wrapping_add(4);
        state[1] = raised;
        let mut place = index;
        if let Some(before) = index.checked_sub(1) {
            self.previous_success = 0;
            if let Some([ahead, found]) = states.get_mut(before..=index)
                && raised > ahead[1]
            {
                std::mem::swap(ahead, found);
                place = before;
            }
        } else {
            self.previous_success = u32::from(found.frequency.wrapping_mul(2) > context.summed);
            self.run_length = self
                .run_length
                .wrapping_add(self.previous_success.cast_signed());
        }
        self.found_state = state_at(context.first_state, place)?;
        self.found_symbol = found.symbol;
        set_summed_frequency(heap, self.min_context, context.summed.wrapping_add(4))?;
        if u32::from(raised) > LARGEST_FREQUENCY && (index == 0 || place != index) {
            self.rescaled(heap, coding)?;
        }
        Ok(Some(found))
    }

    #[inline]
    fn binary_coded<C: SymbolCoding>(
        &mut self,
        heap: &mut [u8],
        context: Context,
        coding: &mut C,
    ) -> Result<Option<State>, Stop> {
        let at = one_state(self.min_context);
        let state = context.only_state();
        self.high_bits_flag = high_bits_flag_3(self.found_symbol);
        let suffix_count = num_stats(heap, context.suffix)?;
        let slot = self.binary_index(state, suffix_count)?;
        let estimate = self.binary.get_mut(slot).ok_or(Stop::Broken)?;
        let probability = u32::from(*estimate);
        let updated = probability.wrapping_sub(mean(probability));
        if coding.one_of_two(state.symbol, probability)? {
            *estimate = low_16(updated.wrapping_add(1 << INTERVAL_BITS));
            self.found_state = at;
            self.found_symbol = state.symbol;
            self.previous_success = 1;
            self.run_length = self.run_length.wrapping_add(1);
            set_frequency(
                heap,
                at,
                state
                    .frequency
                    .wrapping_add(u32::from(state.frequency < 128)),
            )?;
            return Ok(Some(state));
        }
        *estimate = low_16(updated);
        let escape_at = usize::try_from(updated >> 10).map_err(|_| Stop::Broken)?;
        self.initial_escape = u32::from(
            EXPONENTIAL_ESCAPES
                .get(escape_at)
                .copied()
                .ok_or(Stop::Broken)?,
        );
        self.previous_success = 0;
        Ok(None)
    }

    fn coded_after_an_escape<C: SymbolCoding>(
        &mut self,
        heap: &mut [u8],
        escaped: Context,
        coding: &mut C,
    ) -> Result<Option<u8>, Stop> {
        let mut mask = EVERY_SYMBOL_UNMASKED;
        if escaped.count == 1 {
            masked_out(&mut mask, &[escaped.only_state().bytes()]);
        } else {
            masked_out(&mut mask, states(heap, escaped.first_state, escaped.count)?);
        }
        let mut masked = escaped.count;
        let mut suffix = escaped.suffix;
        loop {
            coding.after_an_escape()?;
            let context = loop {
                self.order_fall = self.order_fall.wrapping_add(1);
                if suffix == 0 {
                    return Ok(None);
                }
                coding.take(STEPS_FOR_A_CONTEXT_VISITED)?;
                self.min_context = suffix;
                let context = Context::read(heap, suffix)?;
                suffix = context.suffix;
                if context.count != masked {
                    break context;
                }
            };
            let found = self.masked_coded(heap, context, coding, &mut mask, masked)?;
            if found.is_some() {
                return Ok(found);
            }
            masked = context.count;
        }
    }

    #[inline]
    fn masked_coded<C: SymbolCoding>(
        &mut self,
        heap: &mut [u8],
        context: Context,
        coding: &mut C,
        mask: &mut Mask,
        masked: u32,
    ) -> Result<Option<u8>, Stop> {
        coding.take(
            context
                .count
                .wrapping_mul(STEPS_FOR_A_STATE_CODED_AFTER_AN_ESCAPE)
                .wrapping_add(STEPS_FOR_AN_ESCAPE),
        )?;
        let (escape, see) = self.escape_frequency(heap, context, masked)?;
        let states = states_mut(heap, context.first_state, context.count)?;
        let unmasked = UnmaskedStates::of(states, mask, escape);
        let total = unmasked.total;
        let choice = coding.among_the_unmasked(&unmasked)?;
        let see = see.and_then(|at| self.see.get_mut(at));
        let Choice::Found(index) = choice else {
            if let Some(see) = see {
                see.summed = see.summed.wrapping_add(low_16(total));
            }
            masked_out(mask, states);
            return Ok(None);
        };
        if let Some(see) = see {
            see.updated();
        }
        let state = states.get_mut(index).ok_or(Stop::Broken)?;
        let found = State::of(*state);
        let raised = state[1].wrapping_add(4);
        state[1] = raised;
        self.found_symbol = found.symbol;
        self.found_state = state_at(context.first_state, index)?;
        self.run_length = self.initial_run_length;
        set_summed_frequency(heap, self.min_context, context.summed.wrapping_add(4))?;
        if u32::from(raised) > LARGEST_FREQUENCY {
            self.rescaled(heap, coding)?;
        }
        self.updated(heap, context.suffix, coding)?;
        Ok(Some(found.symbol))
    }

    fn escape_frequency(
        &mut self,
        heap: &[u8],
        context: Context,
        masked: u32,
    ) -> Result<(u32, Option<usize>), Stop> {
        let count = context.count;
        if count == SYMBOLS {
            return Ok((1, None));
        }
        let unmasked = count.wrapping_sub(masked);
        let row = usize::from(
            self.see_row_of_stats
                .get(usize::try_from(unmasked.wrapping_sub(1)).map_err(|_| Stop::Broken)?)
                .copied()
                .ok_or(Stop::Broken)?,
        );
        let suffix_count = num_stats(heap, context.suffix)?;
        let column = u32::from(unmasked < suffix_count.wrapping_sub(count))
            .wrapping_add(u32::from(context.summed < count.wrapping_mul(11)) << 1)
            .wrapping_add(u32::from(masked > unmasked) << 2)
            .wrapping_add(self.high_bits_flag);
        let at = row
            .checked_mul(SEE_COLUMNS)
            .and_then(|start| start.checked_add(usize::try_from(column).ok()?))
            .ok_or(Stop::Broken)?;
        let see = self.see.get_mut(at).ok_or(Stop::Broken)?;
        let summed = u32::from(see.summed);
        let share = summed.wrapping_shr(u32::from(see.shift));
        see.summed = low_16(summed.wrapping_sub(share));
        Ok((share.wrapping_add(u32::from(share == 0)), Some(at)))
    }

    #[inline]
    fn binary_index(&self, state: State, suffix_count: u32) -> Result<usize, Stop> {
        let stats_column = self
            .binary_column_of_stats
            .get(usize::try_from(suffix_count.wrapping_sub(1)).map_err(|_| Stop::Broken)?)
            .copied()
            .ok_or(Stop::Broken)?;
        let column = self
            .previous_success
            .wrapping_add(self.run_length.cast_unsigned().wrapping_shr(26) & 0x20)
            .wrapping_add(u32::from(stats_column))
            .wrapping_add(high_bits_flag_4(state.symbol))
            .wrapping_add(self.high_bits_flag);
        let row = state.frequency.wrapping_sub(1);
        usize::try_from(
            row.wrapping_mul(BINARY_COLUMNS_IN_A_ROW)
                .wrapping_add(column),
        )
        .map_err(|_| Stop::Broken)
    }

    #[cold]
    fn restarted<S: Steps>(&mut self, heap: &mut [u8], steps: &mut S) -> Result<(), Stop> {
        steps.take(RESTART_STEPS)?;
        self.units.restart();
        self.order_fall = self.max_order;
        let capped = i32::try_from(self.max_order.min(12)).unwrap_or(12);
        self.initial_run_length = capped.wrapping_neg().wrapping_sub(1);
        self.run_length = self.initial_run_length;
        self.previous_success = 0;
        let context = self.units.top_unit();
        let first_state = self.units.low_units(SYMBOLS / 2);
        self.min_context = context;
        self.max_context = context;
        self.found_state = first_state;
        self.found_symbol = 0;
        set_u16(heap, context, low_16(SYMBOLS))?;
        set_summed_frequency(heap, context, SYMBOLS.wrapping_add(1))?;
        set_u32(heap, context.wrapping_add(STATS_FIELD), first_state)?;
        set_u32(heap, context.wrapping_add(SUFFIX_FIELD), 0)?;
        for (symbol, state) in (0u8..=u8::MAX).zip(states_mut(heap, first_state, SYMBOLS)?) {
            *state = State {
                symbol,
                frequency: 1,
                successor: 0,
            }
            .bytes();
        }
        for (row, probabilities) in (2u32..).zip(self.binary.as_chunks_mut::<BINARY_COLUMNS>().0) {
            let first_columns = INITIAL_BINARY_ESCAPES.map(|escape| {
                low_16(BINARY_SCALE.wrapping_sub(u32::from(escape).checked_div(row).unwrap_or(0)))
            });
            for columns in probabilities.as_chunks_mut().0 {
                *columns = first_columns;
            }
        }
        for (at, see) in self.see.iter_mut().enumerate() {
            let row = u32::try_from(at / SEE_COLUMNS).unwrap_or(0);
            *see = See {
                summed: low_16(row.wrapping_mul(5).wrapping_add(10) << (PERIOD_BITS - 4)),
                shift: low_8(PERIOD_BITS - 4),
                count: 4,
            };
        }
        Ok(())
    }

    fn updated<S: Steps>(
        &mut self,
        heap: &mut [u8],
        above: u32,
        steps: &mut S,
    ) -> Result<(), Stop> {
        let found = State::read(heap, self.found_state)?;
        let lowest = self.min_context;
        let raised = if found.frequency < LARGEST_FREQUENCY / 4 && above != 0 {
            Some(suffix_raised(heap, above, found.symbol, steps)?)
        } else {
            None
        };
        if self.order_fall == 0 {
            let Some(context) = self.successors_created(heap, found, (above, raised), steps)?
            else {
                return self.restarted(heap, steps);
            };
            self.min_context = context;
            self.max_context = context;
            return set_successor(heap, self.found_state, context);
        }
        if self.units.text_written(heap, found.symbol)? {
            return self.restarted(heap, steps);
        }
        let mut max_successor = self.units.text();
        let mut min_successor = found.successor;
        if min_successor == 0 {
            set_successor(heap, self.found_state, max_successor)?;
            min_successor = lowest;
        } else {
            if min_successor <= max_successor {
                let Some(context) = self.successors_created(heap, found, (above, raised), steps)?
                else {
                    return self.restarted(heap, steps);
                };
                min_successor = context;
            }
            self.order_fall = self.order_fall.wrapping_sub(1);
            if self.order_fall == 0 {
                max_successor = min_successor;
                if self.max_context != lowest {
                    self.units.text_stepped_back();
                }
            }
        }
        let highest = self.max_context;
        self.min_context = min_successor;
        self.max_context = min_successor;
        if highest == lowest {
            return Ok(());
        }
        self.symbol_added_above(
            heap,
            State {
                successor: max_successor,
                ..found
            },
            Chain { lowest, highest },
            steps,
        )
    }

    #[inline]
    fn symbol_added_above<S: Steps>(
        &mut self,
        heap: &mut [u8],
        found: State,
        chain: Chain,
        steps: &mut S,
    ) -> Result<(), Stop> {
        let Chain { lowest, highest } = chain;
        let lowest_context = Context::read(heap, lowest)?;
        let escaped = lowest_context
            .summed
            .wrapping_sub(lowest_context.count)
            .wrapping_sub(found.frequency.wrapping_sub(1));
        let mut at = highest;
        let mut visited = 0usize;
        while at != lowest {
            steps.take(STEPS_FOR_A_CONTEXT_WIDENED)?;
            visited = visited.wrapping_add(1);
            if visited > LONGEST_SUFFIX_CHAIN.wrapping_add(1) {
                return Err(Stop::Broken);
            }
            let context = Context::read(heap, at)?;
            let Some(room) =
                self.room_for_one_more(heap, at, context, lowest_context.count, steps)?
            else {
                return self.restarted(heap, steps);
            };
            let share = room
                .summed
                .wrapping_add(6)
                .wrapping_mul(2)
                .wrapping_mul(found.frequency);
            let whole = escaped.wrapping_add(room.summed);
            let (frequency, summed) = if share < whole.wrapping_mul(6) {
                (
                    1u32.wrapping_add(u32::from(share > whole))
                        .wrapping_add(u32::from(share >= whole.wrapping_mul(4))),
                    room.summed.wrapping_add(3),
                )
            } else {
                let frequency = 4u32
                    .wrapping_add(u32::from(share >= whole.wrapping_mul(9)))
                    .wrapping_add(u32::from(share >= whole.wrapping_mul(12)))
                    .wrapping_add(u32::from(share >= whole.wrapping_mul(15)));
                (frequency, room.summed.wrapping_add(frequency))
            };
            State { frequency, ..found }.write(
                heap,
                room.first_state
                    .wrapping_add(context.count.wrapping_mul(STATE_BYTES)),
            )?;
            set_count_and_summed(heap, at, context.count.wrapping_add(1), summed)?;
            at = context.suffix;
        }
        Ok(())
    }

    fn room_for_one_more<S: Steps>(
        &mut self,
        heap: &mut [u8],
        at: u32,
        context: Context,
        lowest_count: u32,
        steps: &mut S,
    ) -> Result<Option<Room>, Stop> {
        let count = context.count;
        if count == 1 {
            return self.room_beside_the_only_state(heap, at, context, lowest_count, steps);
        }
        let mut first_state = context.first_state;
        if count & 1 == 0 {
            let held = count >> 1;
            let index = self.units.index_for(held)?;
            if index != self.units.index_for(held.wrapping_add(1))? {
                let Some(larger) = self.units.allocated(heap, index.wrapping_add(1), steps)? else {
                    return Ok(None);
                };
                steps.take(held)?;
                moved(heap, first_state, larger, held.wrapping_mul(UNIT_BYTES))?;
                self.units.inserted(heap, first_state, index)?;
                set_u32(heap, at.wrapping_add(STATS_FIELD), larger)?;
                first_state = larger;
            }
        }
        let added = u32::from(count.wrapping_mul(2) < lowest_count).wrapping_add(
            (u32::from(count.wrapping_mul(4) <= lowest_count)
                & u32::from(context.summed <= count.wrapping_mul(8)))
                << 1,
        );
        Ok(Some(Room {
            first_state,
            summed: context.summed.wrapping_add(added),
        }))
    }

    fn room_beside_the_only_state<S: Steps>(
        &mut self,
        heap: &mut [u8],
        at: u32,
        context: Context,
        lowest_count: u32,
        steps: &mut S,
    ) -> Result<Option<Room>, Stop> {
        let Some(first_state) = self.units.allocated(heap, 0, steps)? else {
            return Ok(None);
        };
        let only = context.only_state();
        let frequency = if only.frequency < LARGEST_FREQUENCY / 4 - 1 {
            only.frequency.wrapping_mul(2)
        } else {
            LARGEST_FREQUENCY - 4
        };
        State { frequency, ..only }.write(heap, first_state)?;
        set_u32(heap, at.wrapping_add(STATS_FIELD), first_state)?;
        Ok(Some(Room {
            first_state,
            summed: frequency
                .wrapping_add(self.initial_escape)
                .wrapping_add(u32::from(lowest_count > 3)),
        }))
    }

    #[inline]
    fn successors_created<S: Steps>(
        &mut self,
        heap: &mut [u8],
        found: State,
        above: (u32, Option<Raised>),
        steps: &mut S,
    ) -> Result<Option<u32>, Stop> {
        let up_branch = found.successor;
        let mut count = 0usize;
        if self.order_fall != 0 {
            *self.waiting.first_mut().ok_or(Stop::Broken)? = self.found_state;
            count = 1;
        }
        let mut context = self.min_context;
        let (mut next, mut known) = above;
        while next != 0 {
            steps.take(STEPS_FOR_A_CONTEXT_VISITED)?;
            context = next;
            let state = if let Some(raised) = known.take() {
                next = raised.above;
                raised.state
            } else {
                let above = Context::read(heap, context)?;
                next = above.suffix;
                if above.count == 1 {
                    one_state(context)
                } else {
                    state_of(heap, above, found.symbol, steps)?
                }
            };
            let its_successor = State::read(heap, state)?.successor;
            if its_successor != up_branch {
                context = its_successor;
                if count == 0 {
                    return Ok(Some(context));
                }
                break;
            }
            *self.waiting.get_mut(count).ok_or(Stop::Broken)? = state;
            count = count.wrapping_add(1);
        }
        let new_symbol = u8_at(heap, up_branch)?;
        let only = State {
            symbol: new_symbol,
            frequency: frequency_in_a_new_context(heap, context, new_symbol, steps)?,
            successor: up_branch.wrapping_add(1),
        };
        let created = u32::try_from(count).map_err(|_| Stop::Broken)?;
        steps.take(created.wrapping_mul(STEPS_FOR_A_CONTEXT_CREATED))?;
        for state in self.waiting.get(..count).ok_or(Stop::Broken)?.iter().rev() {
            let Some(created) = self.units.context_unit(heap, steps)? else {
                return Ok(None);
            };
            write_a_context_of_one(heap, created, only, context)?;
            set_successor(heap, *state, created)?;
            context = created;
        }
        Ok(Some(context))
    }

    fn rescaled<S: Steps>(&mut self, heap: &mut [u8], steps: &mut S) -> Result<(), Stop> {
        let context = Context::read(heap, self.min_context)?;
        steps.take(context.count)?;
        let states = states_mut(heap, context.first_state, context.count)?;
        let place = self
            .found_state
            .wrapping_sub(context.first_state)
            .checked_div(STATE_BYTES)
            .and_then(|place| usize::try_from(place).ok())
            .ok_or(Stop::Broken)?;
        states
            .get_mut(..=place)
            .ok_or(Stop::Broken)?
            .rotate_right(1);
        let adder = u32::from(self.order_fall != 0);
        let first = states.first_mut().ok_or(Stop::Broken)?;
        let mut escaped = context.summed.wrapping_sub(u32::from(first[1]));
        first[1] = low_8(u32::from(first[1]).wrapping_add(4).wrapping_add(adder) >> 1);
        let mut before = first[1];
        let mut summed = u32::from(before);
        for index in 1..states.len() {
            let state = states.get_mut(index).ok_or(Stop::Broken)?;
            let old = u32::from(state[1]);
            let halved = low_8(old.wrapping_add(adder) >> 1);
            escaped = escaped.wrapping_sub(old);
            summed = summed.wrapping_add(u32::from(halved));
            state[1] = halved;
            if halved > before {
                let passed = moved_up(states, index, halved)?;
                steps.take(u32::try_from(passed).map_err(|_| Stop::Broken)?)?;
            } else {
                before = halved;
            }
        }
        self.found_state = context.first_state;
        let dropped = states
            .iter()
            .rev()
            .take_while(|state| state[1] == 0)
            .count();
        if dropped != 0 {
            let dropped = u32::try_from(dropped).map_err(|_| Stop::Broken)?;
            return self.zeros_dropped(heap, context, (dropped, summed, escaped), steps);
        }
        set_summed_frequency(
            heap,
            self.min_context,
            summed.wrapping_add(escaped).wrapping_sub(escaped >> 1),
        )
    }

    fn zeros_dropped<S: Steps>(
        &mut self,
        heap: &mut [u8],
        context: Context,
        (dropped, summed, escaped): (u32, u32, u32),
        steps: &mut S,
    ) -> Result<(), Stop> {
        let Context {
            count, first_state, ..
        } = context;
        let mut escaped = escaped.wrapping_add(dropped);
        let left = count.wrapping_sub(dropped);
        let old_units = count.wrapping_add(1) >> 1;
        let old_index = self.units.index_for(old_units)?;
        if left == 0 {
            return Err(Stop::Broken);
        }
        if left == 1 {
            let mut only = State::read(heap, first_state)?;
            loop {
                escaped >>= 1;
                only.frequency = only.frequency.wrapping_add(1) >> 1;
                if escaped <= 1 {
                    break;
                }
            }
            set_u16(heap, self.min_context, 1)?;
            self.found_state = one_state(self.min_context);
            only.write(heap, self.found_state)?;
            return self.units.inserted(heap, first_state, old_index);
        }
        let new_units = left.wrapping_add(1) >> 1;
        let new_index = self.units.index_for(new_units)?;
        if old_index != new_index {
            if let Some(smaller) = self.units.removed(heap, new_index)? {
                steps.take(new_units)?;
                set_u32(heap, self.min_context.wrapping_add(STATS_FIELD), smaller)?;
                moved(
                    heap,
                    first_state,
                    smaller,
                    new_units.wrapping_mul(UNIT_BYTES),
                )?;
                self.units.inserted(heap, first_state, old_index)?;
                self.found_state = smaller;
            } else {
                self.units
                    .split(heap, first_state, old_index, new_index, steps)?;
            }
        }
        set_count_and_summed(
            heap,
            self.min_context,
            left,
            summed.wrapping_add(escaped).wrapping_sub(escaped >> 1),
        )
    }
}

fn mean(probability: u32) -> u32 {
    probability.wrapping_add(1 << (PERIOD_BITS - 2)) >> PERIOD_BITS
}

fn high_bits_flag_3(symbol: u8) -> u32 {
    (u32::from(symbol).wrapping_add(0xC0) >> 5) & 0x08
}

fn high_bits_flag_4(symbol: u8) -> u32 {
    (u32::from(symbol).wrapping_add(0xC0) >> 4) & 0x10
}

#[inline]
fn unmasked_frequency(state: StateRecord, mask: &Mask) -> u32 {
    u32::from(state[1] & mask.get(usize::from(state[0])).copied().unwrap_or(0))
}

#[inline]
fn unmasked_frequencies(states: &[StateRecord], mask: &Mask) -> u32 {
    states.iter().fold(0u32, |sum, state| {
        sum.wrapping_add(unmasked_frequency(*state, mask))
    })
}

fn masked_out(mask: &mut Mask, states: &[StateRecord]) {
    for state in states {
        if let Some(slot) = mask.get_mut(usize::from(state[0])) {
            *slot = 0;
        }
    }
}

const fn one_state(context: u32) -> u32 {
    context.wrapping_add(ONE_STATE_FIELD)
}

#[inline]
fn state_at(first_state: u32, index: usize) -> Result<u32, Stop> {
    let index = u32::try_from(index).map_err(|_| Stop::Broken)?;
    Ok(first_state.wrapping_add(index.wrapping_mul(STATE_BYTES)))
}

fn states_range(first_state: u32, count: u32) -> Result<std::ops::Range<usize>, Stop> {
    let start = usize::try_from(first_state).map_err(|_| Stop::Broken)?;
    let length = usize::try_from(count)
        .ok()
        .and_then(|count| count.checked_mul(STATE_SIZE))
        .ok_or(Stop::Broken)?;
    Ok(start..start.checked_add(length).ok_or(Stop::Broken)?)
}

#[inline]
fn states(heap: &[u8], first_state: u32, count: u32) -> Result<&[StateRecord], Stop> {
    let bytes = heap
        .get(states_range(first_state, count)?)
        .ok_or(Stop::Broken)?;
    Ok(bytes.as_chunks().0)
}

#[inline]
fn states_mut(heap: &mut [u8], first_state: u32, count: u32) -> Result<&mut [StateRecord], Stop> {
    let bytes = heap
        .get_mut(states_range(first_state, count)?)
        .ok_or(Stop::Broken)?;
    Ok(bytes.as_chunks_mut().0)
}

fn index_of<S: Steps>(states: &[StateRecord], symbol: u8, steps: &mut S) -> Result<usize, Stop> {
    let index = place_of(states, symbol).ok_or(Stop::Broken)?;
    let walked = u32::try_from(index).map_err(|_| Stop::Broken)?;
    steps.take(walked.wrapping_add(STEPS_FOR_A_SEARCH))?;
    Ok(index)
}

#[inline]
fn place_of(states: &[StateRecord], symbol: u8) -> Option<usize> {
    let (fours, rest) = states.as_chunks::<STATES_WALKED_TOGETHER>();
    let mut before = 0usize;
    for four in fours {
        if let Some(index) = place_in(four, symbol) {
            return Some(before.wrapping_add(index));
        }
        before = before.wrapping_add(STATES_WALKED_TOGETHER);
    }
    Some(before.wrapping_add(place_in(rest, symbol)?))
}

#[inline]
fn place_in(states: &[StateRecord], symbol: u8) -> Option<usize> {
    states.iter().position(|state| state[0] == symbol)
}

fn state_of<S: Steps>(
    heap: &[u8],
    context: Context,
    symbol: u8,
    steps: &mut S,
) -> Result<u32, Stop> {
    let states = states(heap, context.first_state, context.count)?;
    state_at(context.first_state, index_of(states, symbol, steps)?)
}

fn moved_up(states: &mut [StateRecord], index: usize, frequency: u8) -> Result<usize, Stop> {
    let sorted = states.get(..index).ok_or(Stop::Broken)?;
    let passed = sorted
        .iter()
        .rev()
        .take_while(|state| frequency > state[1])
        .count();
    states
        .get_mut(index.wrapping_sub(passed)..=index)
        .ok_or(Stop::Broken)?
        .rotate_right(1);
    Ok(passed)
}

fn suffix_raised<S: Steps>(
    heap: &mut [u8],
    at: u32,
    symbol: u8,
    steps: &mut S,
) -> Result<Raised, Stop> {
    let context = Context::read(heap, at)?;
    if context.count == 1 {
        let only = one_state(at);
        let frequency = context.only_state().frequency;
        if frequency < 32 {
            set_frequency(heap, only, frequency.wrapping_add(1))?;
        }
        return Ok(Raised {
            state: only,
            above: context.suffix,
        });
    }
    let states = states_mut(heap, context.first_state, context.count)?;
    let mut index = index_of(states, symbol, steps)?;
    if let Some(before) = index.checked_sub(1)
        && let Some([ahead, found]) = states.get_mut(before..=index)
        && found[1] >= ahead[1]
    {
        std::mem::swap(ahead, found);
        index = before;
    }
    let state = states.get_mut(index).ok_or(Stop::Broken)?;
    if u32::from(state[1]) < LARGEST_FREQUENCY - 9 {
        state[1] = state[1].wrapping_add(2);
        set_summed_frequency(heap, at, context.summed.wrapping_add(2))?;
    }
    Ok(Raised {
        state: state_at(context.first_state, index)?,
        above: context.suffix,
    })
}

fn frequency_in_a_new_context<S: Steps>(
    heap: &[u8],
    at: u32,
    symbol: u8,
    steps: &mut S,
) -> Result<u32, Stop> {
    let context = Context::read(heap, at)?;
    if context.count == 1 {
        return Ok(context.only_state().frequency);
    }
    let state = state_of(heap, context, symbol, steps)?;
    let share = State::read(heap, state)?.frequency.wrapping_sub(1);
    let rest = context
        .summed
        .wrapping_sub(context.count)
        .wrapping_sub(share);
    let added = if share.wrapping_mul(2) <= rest {
        u32::from(share.wrapping_mul(5) > rest)
    } else {
        share
            .wrapping_mul(2)
            .wrapping_add(rest.wrapping_mul(3))
            .wrapping_sub(1)
            .checked_div(rest.wrapping_mul(2))
            .ok_or(Stop::Broken)?
    };
    Ok(u32::from(low_8(added.wrapping_add(1))))
}

fn num_stats(heap: &[u8], context: u32) -> Result<u32, Stop> {
    u16_at(heap, context).map(u32::from)
}

fn set_summed_frequency(heap: &mut [u8], context: u32, value: u32) -> Result<(), Stop> {
    set_u16(
        heap,
        context.wrapping_add(SUMMED_FREQUENCY_FIELD),
        low_16(value),
    )
}

fn set_count_and_summed(
    heap: &mut [u8],
    context: u32,
    count: u32,
    summed: u32,
) -> Result<(), Stop> {
    set_u32(heap, context, (summed << 16) | (count & 0xffff))
}

fn write_a_context_of_one(heap: &mut [u8], at: u32, only: State, suffix: u32) -> Result<(), Stop> {
    let [c0, c1] = 1u16.to_le_bytes();
    let [symbol, frequency, s0, s1, s2, s3] = only.bytes();
    let [u0, u1, u2, u3] = suffix.to_le_bytes();
    *record_mut(heap, at)? = [c0, c1, symbol, frequency, s0, s1, s2, s3, u0, u1, u2, u3];
    Ok(())
}

fn set_frequency(heap: &mut [u8], state: u32, value: u32) -> Result<(), Stop> {
    set_u8(heap, state.wrapping_add(FREQUENCY_FIELD), low_8(value))
}

fn set_successor(heap: &mut [u8], state: u32, value: u32) -> Result<(), Stop> {
    set_u32(heap, state.wrapping_add(SUCCESSOR_FIELD), value)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Funded(u32);

    impl Steps for Funded {
        fn take(&mut self, steps: u32) -> Result<(), Stop> {
            self.0 = self.0.checked_sub(steps).ok_or(Stop::Refused)?;
            Ok(())
        }
    }

    fn started_model() -> (PpmdModel, Vec<u8>) {
        let size = 1 << 20;
        let mut heap = vec![0u8; 1 << 20];
        let mut model = PpmdModel::new(size);
        let Ok(()) = model.started(&mut heap, 6, &mut Funded(u32::MAX)) else {
            panic!("the model starts");
        };
        (model, heap)
    }

    #[test]
    fn a_search_for_a_symbol_is_charged_for_every_state_it_walks_over() {
        let (model, heap) = started_model();
        let Ok(root) = Context::read(&heap, model.min_context) else {
            panic!("the first context is in the model's memory");
        };
        assert_eq!(root.count, 256);
        assert_eq!(
            state_of(&heap, root, 255, &mut Funded(259)),
            Err(Stop::Refused)
        );
        for (symbol, charged) in [(0, 5), (100, 105), (255, 260)] {
            let mut funded = Funded(charged);
            assert!(state_of(&heap, root, symbol, &mut funded).is_ok());
            assert_eq!(funded.0, 0);
        }
    }

    #[test]
    fn states_moved_to_a_smaller_block_are_charged_for() {
        const STATES_DROPPED: u32 = 100;
        const UNITS_MOVED: u32 = 78;
        let dropped_with = |funds: u32| {
            let (mut model, mut heap) = started_model();
            let Ok(root) = Context::read(&heap, model.min_context) else {
                panic!("the first context is in the model's memory");
            };
            let Ok(index) = model.units.index_for(UNITS_MOVED) else {
                panic!("a block holds the states left");
            };
            let Ok(Some(block)) = model
                .units
                .allocated(&mut heap, index, &mut Funded(u32::MAX))
            else {
                panic!("the model's memory has a block for the states left");
            };
            assert_eq!(model.units.inserted(&mut heap, block, index), Ok(()));
            let mut funded = Funded(funds);
            let dropped =
                model.zeros_dropped(&mut heap, root, (STATES_DROPPED, 156, 356), &mut funded);
            (dropped, funded.0, model.found_state == block)
        };
        assert_eq!(dropped_with(UNITS_MOVED), (Ok(()), 0, true));
        assert_eq!(dropped_with(UNITS_MOVED - 1).0, Err(Stop::Refused));
    }
}
