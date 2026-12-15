use super::ppmd_units::{
    Broken, STATE_BYTES, Steps, UNIT_BYTES, UnitArea, low_8, low_16, moved, set_u8, set_u16,
    set_u32, u8_at, u16_at, u32_at,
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
const LONGEST_SUFFIX_CHAIN: usize = 64;
const EXPONENTIAL_ESCAPES: [u8; 16] = [25, 14, 9, 7, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2];
const INITIAL_BINARY_ESCAPES: [u16; 8] = [
    0x3CDD, 0x1F3F, 0x59BF, 0x48F3, 0x64A1, 0x5ABC, 0x6632, 0x6051,
];
const RESTART_STEPS: u32 = 9_000;
const INITIAL_BINARY_ESCAPE_COLUMNS: usize = 7;
const SUMMED_FREQUENCY_FIELD: u32 = 2;
const STATS_FIELD: u32 = 4;
const SUFFIX_FIELD: u32 = 8;
const ONE_STATE_FIELD: u32 = 2;
const FREQUENCY_FIELD: u32 = 1;
const SUCCESSOR_FIELD: u32 = 2;
const STATE_SIZE: usize = 6;

pub enum Choice {
    Found(usize),
    Escaped,
}

pub struct Choices<'h> {
    pub states: &'h [u8],
    pub mask: &'h [u8; 256],
    pub total: u32,
}

impl Choices<'_> {
    pub fn each(&self) -> impl Iterator<Item = (u8, u32)> + '_ {
        self.states.as_chunks::<STATE_SIZE>().0.iter().map(|state| {
            let symbol = state.first().copied().unwrap_or(0);
            let frequency = state.get(1).copied().unwrap_or(0)
                & self.mask.get(usize::from(symbol)).copied().unwrap_or(0);
            (symbol, u32::from(frequency))
        })
    }
}

pub trait SymbolCoding: Steps {
    fn one_of_two(&mut self, symbol: u8, probability: u32) -> Result<bool, Self::Stop>;

    fn among(&mut self, choices: &Choices<'_>) -> Result<Choice, Self::Stop>;

    fn after_an_escape(&mut self) -> Result<(), Self::Stop>;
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
        }
    }

    pub fn started<S: Steps>(
        &mut self,
        heap: &mut [u8],
        max_order: u32,
        steps: &mut S,
    ) -> Result<(), S::Stop> {
        self.max_order = max_order;
        self.restarted(heap, steps)
    }

    pub fn coded<C: SymbolCoding>(
        &mut self,
        heap: &mut [u8],
        coding: &mut C,
    ) -> Result<Option<u8>, C::Stop> {
        coding.take(1)?;
        let mut mask = [u8::MAX; 256];
        if num_stats(heap, self.min_context)? == 1 {
            if let Some(symbol) = self.binary_coded(heap, coding, &mut mask)? {
                return Ok(Some(symbol));
            }
        } else if let Some(symbol) = self.first_coded(heap, coding, &mut mask)? {
            return Ok(Some(symbol));
        }
        loop {
            coding.after_an_escape()?;
            let masked = num_stats(heap, self.min_context)?;
            let mut context = self.min_context;
            loop {
                self.order_fall = self.order_fall.wrapping_add(1);
                context = suffix(heap, context)?;
                if context == 0 {
                    return Ok(None);
                }
                coding.take(1)?;
                if num_stats(heap, context)? != masked {
                    break;
                }
            }
            self.min_context = context;
            if let Some(symbol) = self.masked_coded(heap, coding, &mut mask, masked)? {
                return Ok(Some(symbol));
            }
        }
    }

    fn first_coded<C: SymbolCoding>(
        &mut self,
        heap: &mut [u8],
        coding: &mut C,
        mask: &mut [u8; 256],
    ) -> Result<Option<u8>, C::Stop> {
        let context = self.min_context;
        let count = num_stats(heap, context)?;
        coding.take(count)?;
        let first_state = stats(heap, context)?;
        let choices = Choices {
            states: states(heap, first_state, count)?,
            mask,
            total: summed_frequency(heap, context)?,
        };
        match coding.among(&choices)? {
            Choice::Found(index) => {
                let state = state_at(first_state, index)?;
                let symbol = u8_at(heap, state)?;
                self.found_state = state;
                if index == 0 {
                    self.first_found(heap, coding)?;
                } else {
                    self.previous_success = 0;
                    self.later_found(heap, coding)?;
                }
                Ok(Some(symbol))
            }
            Choice::Escaped => {
                self.previous_success = 0;
                self.high_bits_flag = high_bits_flag_3(u8_at(heap, self.found_state)?);
                masked_out(mask, states(heap, first_state, count)?);
                Ok(None)
            }
        }
    }

    fn binary_coded<C: SymbolCoding>(
        &mut self,
        heap: &mut [u8],
        coding: &mut C,
        mask: &mut [u8; 256],
    ) -> Result<Option<u8>, C::Stop> {
        let state = one_state(self.min_context);
        let symbol = u8_at(heap, state)?;
        let at = self.binary_index(heap)?;
        let probability = u32::from(self.binary.get(at).copied().ok_or(Broken)?);
        let updated = probability.wrapping_sub(mean(probability));
        if coding.one_of_two(symbol, probability)? {
            *self.binary.get_mut(at).ok_or(Broken)? =
                low_16(updated.wrapping_add(1 << INTERVAL_BITS));
            self.binary_found(heap, state, coding)?;
            return Ok(Some(symbol));
        }
        *self.binary.get_mut(at).ok_or(Broken)? = low_16(updated);
        let escape_at = usize::try_from(updated >> 10).map_err(|_| Broken)?;
        self.initial_escape = u32::from(EXPONENTIAL_ESCAPES.get(escape_at).copied().ok_or(Broken)?);
        *mask.get_mut(usize::from(symbol)).ok_or(Broken)? = 0;
        self.previous_success = 0;
        Ok(None)
    }

    fn masked_coded<C: SymbolCoding>(
        &mut self,
        heap: &mut [u8],
        coding: &mut C,
        mask: &mut [u8; 256],
        masked: u32,
    ) -> Result<Option<u8>, C::Stop> {
        let context = self.min_context;
        let count = num_stats(heap, context)?;
        coding.take(count)?;
        let first_state = stats(heap, context)?;
        let (escape, see) = self.escape_frequency(heap, masked)?;
        let unmasked = Choices {
            states: states(heap, first_state, count)?,
            mask,
            total: 0,
        }
        .each()
        .fold(0u32, |sum, (_, frequency)| sum.wrapping_add(frequency));
        let choices = Choices {
            states: states(heap, first_state, count)?,
            mask,
            total: unmasked.wrapping_add(escape),
        };
        let total = choices.total;
        match coding.among(&choices)? {
            Choice::Found(index) => {
                if let Some(see) = see.and_then(|at| self.see.get_mut(at)) {
                    see.updated();
                }
                let state = state_at(first_state, index)?;
                let symbol = u8_at(heap, state)?;
                self.found_state = state;
                self.found_after_an_escape(heap, coding)?;
                Ok(Some(symbol))
            }
            Choice::Escaped => {
                if let Some(see) = see.and_then(|at| self.see.get_mut(at)) {
                    see.summed = see.summed.wrapping_add(low_16(total));
                }
                masked_out(mask, states(heap, first_state, count)?);
                Ok(None)
            }
        }
    }

    fn escape_frequency(
        &mut self,
        heap: &[u8],
        masked: u32,
    ) -> Result<(u32, Option<usize>), Broken> {
        let context = self.min_context;
        let count = num_stats(heap, context)?;
        if count == SYMBOLS {
            return Ok((1, None));
        }
        let unmasked = count.wrapping_sub(masked);
        let row = usize::from(
            self.see_row_of_stats
                .get(usize::try_from(unmasked.wrapping_sub(1)).map_err(|_| Broken)?)
                .copied()
                .ok_or(Broken)?,
        );
        let suffix_count = num_stats(heap, suffix(heap, context)?)?;
        let column = u32::from(unmasked < suffix_count.wrapping_sub(count))
            .wrapping_add(u32::from(summed_frequency(heap, context)? < count.wrapping_mul(11)) << 1)
            .wrapping_add(u32::from(masked > unmasked) << 2)
            .wrapping_add(self.high_bits_flag);
        let at = row
            .checked_mul(SEE_COLUMNS)
            .and_then(|start| start.checked_add(usize::try_from(column).ok()?))
            .ok_or(Broken)?;
        let see = self.see.get_mut(at).ok_or(Broken)?;
        let summed = u32::from(see.summed);
        let share = summed.wrapping_shr(u32::from(see.shift));
        see.summed = low_16(summed.wrapping_sub(share));
        Ok((share.wrapping_add(u32::from(share == 0)), Some(at)))
    }

    fn binary_index(&mut self, heap: &[u8]) -> Result<usize, Broken> {
        let state = one_state(self.min_context);
        let flag_3 = high_bits_flag_3(u8_at(heap, self.found_state)?);
        let flag_4 = high_bits_flag_4(u8_at(heap, state)?);
        self.high_bits_flag = flag_3;
        let row = u32::from(u8_at(heap, state.wrapping_add(FREQUENCY_FIELD))?)
            .checked_sub(1)
            .ok_or(Broken)?;
        let suffix_count = num_stats(heap, suffix(heap, self.min_context)?)?;
        let stats_column = self
            .binary_column_of_stats
            .get(usize::try_from(suffix_count.checked_sub(1).ok_or(Broken)?).map_err(|_| Broken)?)
            .copied()
            .ok_or(Broken)?;
        let column = self
            .previous_success
            .wrapping_add(self.run_length.cast_unsigned().wrapping_shr(26) & 0x20)
            .wrapping_add(u32::from(stats_column))
            .wrapping_add(flag_4)
            .wrapping_add(flag_3);
        usize::try_from(row)
            .ok()
            .and_then(|row| row.checked_mul(BINARY_COLUMNS))
            .and_then(|start| start.checked_add(usize::try_from(column).ok()?))
            .filter(|at| *at < BINARY_ROWS * BINARY_COLUMNS)
            .ok_or(Broken)
    }

    fn restarted<S: Steps>(&mut self, heap: &mut [u8], steps: &mut S) -> Result<(), S::Stop> {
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
        set_u16(heap, context, low_16(SYMBOLS))?;
        set_summed_frequency(heap, context, SYMBOLS.wrapping_add(1))?;
        set_u32(heap, context.wrapping_add(STATS_FIELD), first_state)?;
        set_u32(heap, context.wrapping_add(SUFFIX_FIELD), 0)?;
        for symbol in 0..SYMBOLS {
            let state = first_state.wrapping_add(symbol.wrapping_mul(STATE_BYTES));
            set_u8(heap, state, low_8(symbol))?;
            set_frequency(heap, state, 1)?;
            set_successor(heap, state, 0)?;
        }
        for (at, probability) in self.binary.iter_mut().enumerate() {
            let row = u32::try_from(at / BINARY_COLUMNS).unwrap_or(0);
            let escape = INITIAL_BINARY_ESCAPES
                .get(at & INITIAL_BINARY_ESCAPE_COLUMNS)
                .copied()
                .unwrap_or(0);
            *probability = low_16(
                BINARY_SCALE.wrapping_sub(
                    u32::from(escape)
                        .checked_div(row.wrapping_add(2))
                        .unwrap_or(0),
                ),
            );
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

    fn first_found<S: Steps>(&mut self, heap: &mut [u8], steps: &mut S) -> Result<(), S::Stop> {
        let state = self.found_state;
        let context = self.min_context;
        let frequency = frequency(heap, state)?;
        let summed = summed_frequency(heap, context)?;
        self.previous_success = u32::from(frequency.wrapping_mul(2) > summed);
        self.run_length = self
            .run_length
            .wrapping_add(self.previous_success.cast_signed());
        set_summed_frequency(heap, context, summed.wrapping_add(4))?;
        let raised = frequency.wrapping_add(4);
        set_frequency(heap, state, raised)?;
        if raised > LARGEST_FREQUENCY {
            self.rescaled(heap, steps)?;
        }
        self.next_context(heap, steps)
    }

    fn later_found<S: Steps>(&mut self, heap: &mut [u8], steps: &mut S) -> Result<(), S::Stop> {
        let mut state = self.found_state;
        let context = self.min_context;
        let raised = frequency(heap, state)?.wrapping_add(4);
        set_summed_frequency(
            heap,
            context,
            summed_frequency(heap, context)?.wrapping_add(4),
        )?;
        set_frequency(heap, state, raised)?;
        let before = state.wrapping_sub(STATE_BYTES);
        if raised > frequency(heap, before)? {
            swapped(heap, state, before)?;
            state = before;
            self.found_state = state;
            if raised > LARGEST_FREQUENCY {
                self.rescaled(heap, steps)?;
            }
        }
        self.next_context(heap, steps)
    }

    fn found_after_an_escape<S: Steps>(
        &mut self,
        heap: &mut [u8],
        steps: &mut S,
    ) -> Result<(), S::Stop> {
        let state = self.found_state;
        let context = self.min_context;
        let raised = frequency(heap, state)?.wrapping_add(4);
        self.run_length = self.initial_run_length;
        set_summed_frequency(
            heap,
            context,
            summed_frequency(heap, context)?.wrapping_add(4),
        )?;
        set_frequency(heap, state, raised)?;
        if raised > LARGEST_FREQUENCY {
            self.rescaled(heap, steps)?;
        }
        self.updated(heap, steps)
    }

    fn binary_found<S: Steps>(
        &mut self,
        heap: &mut [u8],
        state: u32,
        steps: &mut S,
    ) -> Result<(), S::Stop> {
        let frequency = frequency(heap, state)?;
        self.found_state = state;
        self.previous_success = 1;
        self.run_length = self.run_length.wrapping_add(1);
        set_frequency(
            heap,
            state,
            frequency.wrapping_add(u32::from(frequency < 128)),
        )?;
        self.next_context(heap, steps)
    }

    fn next_context<S: Steps>(&mut self, heap: &mut [u8], steps: &mut S) -> Result<(), S::Stop> {
        let successor = successor(heap, self.found_state)?;
        if self.order_fall == 0 && successor >= self.units.units_start() {
            self.min_context = successor;
            self.max_context = successor;
            return Ok(());
        }
        self.updated(heap, steps)
    }

    fn updated<S: Steps>(&mut self, heap: &mut [u8], steps: &mut S) -> Result<(), S::Stop> {
        let found_symbol = u8_at(heap, self.found_state)?;
        if frequency(heap, self.found_state)? < LARGEST_FREQUENCY / 4 {
            self.suffix_raised(heap, found_symbol, steps)?;
        }
        if self.order_fall == 0 {
            let Some(context) = self.successors_created(heap, steps)? else {
                return self.restarted(heap, steps);
            };
            self.min_context = context;
            self.max_context = context;
            return Ok(set_successor(heap, self.found_state, context)?);
        }
        if self.units.text_written(heap, found_symbol)? {
            return self.restarted(heap, steps);
        }
        let mut max_successor = self.units.text();
        let mut min_successor = successor(heap, self.found_state)?;
        if min_successor == 0 {
            set_successor(heap, self.found_state, max_successor)?;
            min_successor = self.min_context;
        } else {
            if min_successor <= max_successor {
                let Some(context) = self.successors_created(heap, steps)? else {
                    return self.restarted(heap, steps);
                };
                min_successor = context;
            }
            self.order_fall = self.order_fall.wrapping_sub(1);
            if self.order_fall == 0 {
                max_successor = min_successor;
                if self.max_context != self.min_context {
                    self.units.text_stepped_back();
                }
            }
        }
        let lowest = self.min_context;
        let highest = self.max_context;
        self.min_context = min_successor;
        self.max_context = min_successor;
        if highest == lowest {
            return Ok(());
        }
        self.symbol_added_above(heap, lowest, highest, max_successor, steps)
    }

    fn suffix_raised<S: Steps>(
        &mut self,
        heap: &mut [u8],
        found_symbol: u8,
        steps: &mut S,
    ) -> Result<(), S::Stop> {
        let context = suffix(heap, self.min_context)?;
        if context == 0 {
            return Ok(());
        }
        if num_stats(heap, context)? == 1 {
            let state = one_state(context);
            let frequency = frequency(heap, state)?;
            if frequency < 32 {
                set_frequency(heap, state, frequency.wrapping_add(1))?;
            }
            return Ok(());
        }
        let mut state = stats(heap, context)?;
        if u8_at(heap, state)? != found_symbol {
            state = state_of(heap, context, found_symbol, steps)?;
            let before = state.wrapping_sub(STATE_BYTES);
            if frequency(heap, state)? >= frequency(heap, before)? {
                swapped(heap, state, before)?;
                state = before;
            }
        }
        let frequency = frequency(heap, state)?;
        if frequency < LARGEST_FREQUENCY - 9 {
            set_frequency(heap, state, frequency.wrapping_add(2))?;
            set_summed_frequency(
                heap,
                context,
                summed_frequency(heap, context)?.wrapping_add(2),
            )?;
        }
        Ok(())
    }

    fn symbol_added_above<S: Steps>(
        &mut self,
        heap: &mut [u8],
        lowest: u32,
        highest: u32,
        successor: u32,
        steps: &mut S,
    ) -> Result<(), S::Stop> {
        let found_symbol = u8_at(heap, self.found_state)?;
        let found_frequency = frequency(heap, self.found_state)?;
        let lowest_count = num_stats(heap, lowest)?;
        let escaped = summed_frequency(heap, lowest)?
            .wrapping_sub(lowest_count)
            .wrapping_sub(found_frequency.wrapping_sub(1));
        let mut context = highest;
        let mut visited = 0usize;
        while context != lowest {
            steps.take(1)?;
            visited = visited.wrapping_add(1);
            if visited > LONGEST_SUFFIX_CHAIN.wrapping_add(1) {
                return Err(Broken.into());
            }
            let count = num_stats(heap, context)?;
            let Some(mut summed) =
                self.room_for_one_more(heap, context, count, lowest_count, steps)?
            else {
                return self.restarted(heap, steps);
            };
            let state = state_at(
                stats(heap, context)?,
                usize::try_from(count).map_err(|_| Broken)?,
            )?;
            let mut share = summed
                .wrapping_add(6)
                .wrapping_mul(2)
                .wrapping_mul(found_frequency);
            let whole = escaped.wrapping_add(summed);
            set_u8(heap, state, found_symbol)?;
            set_u16(heap, context, low_16(count.wrapping_add(1)))?;
            set_successor(heap, state, successor)?;
            if share < whole.wrapping_mul(6) {
                share = 1u32
                    .wrapping_add(u32::from(share > whole))
                    .wrapping_add(u32::from(share >= whole.wrapping_mul(4)));
                summed = summed.wrapping_add(3);
            } else {
                share = 4u32
                    .wrapping_add(u32::from(share >= whole.wrapping_mul(9)))
                    .wrapping_add(u32::from(share >= whole.wrapping_mul(12)))
                    .wrapping_add(u32::from(share >= whole.wrapping_mul(15)));
                summed = summed.wrapping_add(share);
            }
            set_summed_frequency(heap, context, summed)?;
            set_frequency(heap, state, share)?;
            context = suffix(heap, context)?;
        }
        Ok(())
    }

    fn room_for_one_more<S: Steps>(
        &mut self,
        heap: &mut [u8],
        context: u32,
        count: u32,
        lowest_count: u32,
        steps: &mut S,
    ) -> Result<Option<u32>, S::Stop> {
        if count != 1 {
            if count & 1 == 0 {
                let held = count >> 1;
                let index = self.units.index_for(held)?;
                if index != self.units.index_for(held.wrapping_add(1))? {
                    let Some(larger) = self.units.allocated(heap, index.wrapping_add(1), steps)?
                    else {
                        return Ok(None);
                    };
                    let old = stats(heap, context)?;
                    steps.take(held)?;
                    moved(heap, old, larger, held.wrapping_mul(UNIT_BYTES))?;
                    self.units.inserted(heap, old, index)?;
                    set_u32(heap, context.wrapping_add(STATS_FIELD), larger)?;
                }
            }
            let summed = summed_frequency(heap, context)?;
            let added = u32::from(count.wrapping_mul(2) < lowest_count).wrapping_add(
                (u32::from(count.wrapping_mul(4) <= lowest_count)
                    & u32::from(summed <= count.wrapping_mul(8)))
                    << 1,
            );
            return Ok(Some(summed.wrapping_add(added)));
        }
        let Some(first_state) = self.units.allocated(heap, 0, steps)? else {
            return Ok(None);
        };
        let one = one_state(context);
        let mut frequency = frequency(heap, one)?;
        set_u8(heap, first_state, u8_at(heap, one)?)?;
        set_successor(heap, first_state, successor(heap, one)?)?;
        set_u32(heap, context.wrapping_add(STATS_FIELD), first_state)?;
        frequency = if frequency < LARGEST_FREQUENCY / 4 - 1 {
            frequency.wrapping_mul(2)
        } else {
            LARGEST_FREQUENCY - 4
        };
        set_frequency(heap, first_state, frequency)?;
        Ok(Some(
            frequency
                .wrapping_add(self.initial_escape)
                .wrapping_add(u32::from(lowest_count > 3)),
        ))
    }

    fn successors_created<S: Steps>(
        &mut self,
        heap: &mut [u8],
        steps: &mut S,
    ) -> Result<Option<u32>, S::Stop> {
        let found_symbol = u8_at(heap, self.found_state)?;
        let up_branch = successor(heap, self.found_state)?;
        let mut waiting = [0u32; LONGEST_SUFFIX_CHAIN];
        let mut count = 0usize;
        if self.order_fall != 0 {
            *waiting.get_mut(count).ok_or(Broken)? = self.found_state;
            count = count.wrapping_add(1);
        }
        let mut context = self.min_context;
        loop {
            let next = suffix(heap, context)?;
            if next == 0 {
                break;
            }
            steps.take(1)?;
            context = next;
            let state = if num_stats(heap, context)? == 1 {
                one_state(context)
            } else {
                state_of(heap, context, found_symbol, steps)?
            };
            let its_successor = successor(heap, state)?;
            if its_successor != up_branch {
                context = its_successor;
                if count == 0 {
                    return Ok(Some(context));
                }
                break;
            }
            *waiting.get_mut(count).ok_or(Broken)? = state;
            count = count.wrapping_add(1);
        }
        let new_symbol = u8_at(heap, up_branch)?;
        let next_up = up_branch.wrapping_add(1);
        let new_frequency = Self::frequency_in_a_new_context(heap, context, new_symbol, steps)?;
        while let Some(last) = count.checked_sub(1) {
            steps.take(1)?;
            let Some(created) = self.units.context_unit(heap, steps)? else {
                return Ok(None);
            };
            set_u16(heap, created, 1)?;
            let one = one_state(created);
            set_u8(heap, one, new_symbol)?;
            set_frequency(heap, one, new_frequency)?;
            set_successor(heap, one, next_up)?;
            set_u32(heap, created.wrapping_add(SUFFIX_FIELD), context)?;
            count = last;
            set_successor(heap, waiting.get(count).copied().ok_or(Broken)?, created)?;
            context = created;
        }
        Ok(Some(context))
    }

    fn frequency_in_a_new_context<S: Steps>(
        heap: &[u8],
        context: u32,
        symbol: u8,
        steps: &mut S,
    ) -> Result<u32, S::Stop> {
        if num_stats(heap, context)? == 1 {
            return Ok(frequency(heap, one_state(context))?);
        }
        let state = state_of(heap, context, symbol, steps)?;
        let share = frequency(heap, state)?.wrapping_sub(1);
        let rest = summed_frequency(heap, context)?
            .wrapping_sub(num_stats(heap, context)?)
            .wrapping_sub(share);
        let added = if share.wrapping_mul(2) <= rest {
            u32::from(share.wrapping_mul(5) > rest)
        } else {
            share
                .wrapping_mul(2)
                .wrapping_add(rest.wrapping_mul(3))
                .wrapping_sub(1)
                .checked_div(rest.wrapping_mul(2))
                .ok_or(Broken)?
        };
        Ok(u32::from(low_8(added.wrapping_add(1))))
    }

    fn rescaled<S: Steps>(&mut self, heap: &mut [u8], steps: &mut S) -> Result<(), S::Stop> {
        let context = self.min_context;
        let first_state = stats(heap, context)?;
        let count = num_stats(heap, context)?;
        steps.take(count)?;
        let mut state = self.found_state;
        if state != first_state {
            let found = state_bytes(heap, state)?;
            while state != first_state {
                let before = state.wrapping_sub(STATE_BYTES);
                moved(heap, before, state, STATE_BYTES)?;
                state = before;
            }
            set_state_bytes(heap, state, found)?;
        }
        let first = frequency(heap, state)?;
        let mut escaped = summed_frequency(heap, context)?.wrapping_sub(first);
        let adder = u32::from(self.order_fall != 0);
        let mut summed = first.wrapping_add(4).wrapping_add(adder) >> 1;
        set_frequency(heap, state, summed)?;
        for _ in 1..count {
            state = state.wrapping_add(STATE_BYTES);
            let old = frequency(heap, state)?;
            escaped = escaped.wrapping_sub(old);
            let halved = old.wrapping_add(adder) >> 1;
            summed = summed.wrapping_add(halved);
            set_frequency(heap, state, halved)?;
            if halved > frequency(heap, state.wrapping_sub(STATE_BYTES))? {
                Self::moved_up(heap, first_state, state, halved, steps)?;
            }
        }
        if frequency(heap, state)? == 0 {
            return Ok(self.zeros_dropped(heap, first_state, state, count, summed, escaped)?);
        }
        set_summed_frequency(
            heap,
            context,
            summed.wrapping_add(escaped).wrapping_sub(escaped >> 1),
        )?;
        self.found_state = self::stats(heap, context)?;
        Ok(())
    }

    fn moved_up<S: Steps>(
        heap: &mut [u8],
        first_state: u32,
        state: u32,
        frequency_of_it: u32,
        steps: &mut S,
    ) -> Result<(), S::Stop> {
        let kept = state_bytes(heap, state)?;
        let mut at = state;
        loop {
            steps.take(1)?;
            let before = at.wrapping_sub(STATE_BYTES);
            moved(heap, before, at, STATE_BYTES)?;
            at = before;
            if at == first_state
                || frequency_of_it <= frequency(heap, at.wrapping_sub(STATE_BYTES))?
            {
                break;
            }
        }
        Ok(set_state_bytes(heap, at, kept)?)
    }

    fn zeros_dropped(
        &mut self,
        heap: &mut [u8],
        first_state: u32,
        last: u32,
        count: u32,
        summed: u32,
        escaped: u32,
    ) -> Result<(), Broken> {
        let context = self.min_context;
        let mut state = last;
        let mut dropped = 0u32;
        while frequency(heap, state)? == 0 {
            dropped = dropped.wrapping_add(1);
            if dropped >= count {
                return Err(Broken);
            }
            state = state.wrapping_sub(STATE_BYTES);
        }
        let mut escaped = escaped.wrapping_add(dropped);
        let left = count.wrapping_sub(dropped);
        set_u16(heap, context, low_16(left))?;
        let old_units = count.wrapping_add(1) >> 1;
        if left == 1 {
            let mut frequency = frequency(heap, first_state)?;
            loop {
                escaped >>= 1;
                frequency = frequency.wrapping_add(1) >> 1;
                if escaped <= 1 {
                    break;
                }
            }
            let one = one_state(context);
            moved(heap, first_state, one, STATE_BYTES)?;
            set_frequency(heap, one, frequency)?;
            self.found_state = one;
            let index = self.units.index_for(old_units)?;
            return self.units.inserted(heap, first_state, index);
        }
        let new_units = left.wrapping_add(1) >> 1;
        if old_units != new_units {
            let old_index = self.units.index_for(old_units)?;
            let new_index = self.units.index_for(new_units)?;
            if old_index != new_index {
                if let Some(smaller) = self.units.removed(heap, new_index)? {
                    set_u32(heap, context.wrapping_add(STATS_FIELD), smaller)?;
                    moved(
                        heap,
                        first_state,
                        smaller,
                        new_units.wrapping_mul(UNIT_BYTES),
                    )?;
                    self.units.inserted(heap, first_state, old_index)?;
                } else {
                    self.units.split(heap, first_state, old_index, new_index)?;
                }
            }
        }
        set_summed_frequency(
            heap,
            context,
            summed.wrapping_add(escaped).wrapping_sub(escaped >> 1),
        )?;
        self.found_state = self::stats(heap, context)?;
        Ok(())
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

fn masked_out(mask: &mut [u8; 256], states: &[u8]) {
    for state in states.as_chunks::<STATE_SIZE>().0 {
        if let Some(slot) = state
            .first()
            .and_then(|symbol| mask.get_mut(usize::from(*symbol)))
        {
            *slot = 0;
        }
    }
}

const fn one_state(context: u32) -> u32 {
    context.wrapping_add(ONE_STATE_FIELD)
}

fn state_at(first_state: u32, index: usize) -> Result<u32, Broken> {
    let index = u32::try_from(index).map_err(|_| Broken)?;
    Ok(first_state.wrapping_add(index.wrapping_mul(STATE_BYTES)))
}

fn states(heap: &[u8], first_state: u32, count: u32) -> Result<&[u8], Broken> {
    let start = usize::try_from(first_state).map_err(|_| Broken)?;
    let length = usize::try_from(count)
        .ok()
        .and_then(|count| count.checked_mul(STATE_SIZE))
        .ok_or(Broken)?;
    heap.get(start..start.checked_add(length).ok_or(Broken)?)
        .ok_or(Broken)
}

fn state_of<S: Steps>(
    heap: &[u8],
    context: u32,
    symbol: u8,
    steps: &mut S,
) -> Result<u32, S::Stop> {
    let first_state = stats(heap, context)?;
    let count = num_stats(heap, context)?;
    steps.take(count)?;
    Ok(states(heap, first_state, count)?
        .as_chunks::<STATE_SIZE>()
        .0
        .iter()
        .position(|state| state.first() == Some(&symbol))
        .ok_or(Broken)
        .and_then(|index| state_at(first_state, index))?)
}

fn num_stats(heap: &[u8], context: u32) -> Result<u32, Broken> {
    u16_at(heap, context).map(u32::from)
}

fn summed_frequency(heap: &[u8], context: u32) -> Result<u32, Broken> {
    u16_at(heap, context.wrapping_add(SUMMED_FREQUENCY_FIELD)).map(u32::from)
}

fn set_summed_frequency(heap: &mut [u8], context: u32, value: u32) -> Result<(), Broken> {
    set_u16(
        heap,
        context.wrapping_add(SUMMED_FREQUENCY_FIELD),
        low_16(value),
    )
}

fn stats(heap: &[u8], context: u32) -> Result<u32, Broken> {
    u32_at(heap, context.wrapping_add(STATS_FIELD))
}

fn suffix(heap: &[u8], context: u32) -> Result<u32, Broken> {
    u32_at(heap, context.wrapping_add(SUFFIX_FIELD))
}

fn frequency(heap: &[u8], state: u32) -> Result<u32, Broken> {
    u8_at(heap, state.wrapping_add(FREQUENCY_FIELD)).map(u32::from)
}

fn set_frequency(heap: &mut [u8], state: u32, value: u32) -> Result<(), Broken> {
    set_u8(heap, state.wrapping_add(FREQUENCY_FIELD), low_8(value))
}

fn successor(heap: &[u8], state: u32) -> Result<u32, Broken> {
    u32_at(heap, state.wrapping_add(SUCCESSOR_FIELD))
}

fn set_successor(heap: &mut [u8], state: u32, value: u32) -> Result<(), Broken> {
    set_u32(heap, state.wrapping_add(SUCCESSOR_FIELD), value)
}

fn state_bytes(heap: &[u8], state: u32) -> Result<[u8; STATE_SIZE], Broken> {
    let start = usize::try_from(state).map_err(|_| Broken)?;
    heap.get(start..start.checked_add(STATE_SIZE).ok_or(Broken)?)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(Broken)
}

fn set_state_bytes(heap: &mut [u8], state: u32, bytes: [u8; STATE_SIZE]) -> Result<(), Broken> {
    let start = usize::try_from(state).map_err(|_| Broken)?;
    heap.get_mut(start..start.checked_add(STATE_SIZE).ok_or(Broken)?)
        .ok_or(Broken)?
        .copy_from_slice(&bytes);
    Ok(())
}

fn swapped(heap: &mut [u8], first: u32, second: u32) -> Result<(), Broken> {
    let first_bytes = state_bytes(heap, first)?;
    let second_bytes = state_bytes(heap, second)?;
    set_state_bytes(heap, first, second_bytes)?;
    set_state_bytes(heap, second, first_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Funded(u32);

    impl Steps for Funded {
        type Stop = Broken;

        fn take(&mut self, steps: u32) -> Result<(), Broken> {
            self.0 = self.0.checked_sub(steps).ok_or(Broken)?;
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
    fn a_search_for_a_symbol_among_a_contexts_states_is_charged_for_every_state_before_it_starts() {
        let (model, heap) = started_model();
        let root = model.min_context;
        assert_eq!(num_stats(&heap, root), Ok(256));
        assert_eq!(state_of(&heap, root, 255, &mut Funded(255)), Err(Broken));
        let mut funded = Funded(256);
        assert!(state_of(&heap, root, 255, &mut funded).is_ok());
        assert_eq!(funded.0, 0);
    }
}
