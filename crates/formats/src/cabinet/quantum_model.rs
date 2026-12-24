const SYMBOLS_A_MODEL_HOLDS: usize = 64;
const TOTALS_COMPARED_AT_ONCE: usize = 8;
const TOTALS_HELD: usize = SYMBOLS_A_MODEL_HOLDS + TOTALS_COMPARED_AT_ONCE;
const GROWTH_OF_A_DECODED_SYMBOL: i16 = 8;
const TOTAL_SHRUNK_ABOVE: i16 = 3800;
const SHRINKS_UP_TO_THE_FIRST_SORT: u8 = 4;
const SHRINKS_BETWEEN_SORTS: u8 = 50;

pub struct QuantumModel {
    totals_from: [i16; TOTALS_HELD],
    symbols: [u8; SYMBOLS_A_MODEL_HOLDS],
    count: usize,
    shrinks_before_a_sort: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SymbolShare {
    pub symbol: u8,
    pub below: u32,
    pub up_to: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shrinking {
    NotDue,
    Halving,
    Sorting,
}

impl QuantumModel {
    pub fn of(first_symbol: u8, count: usize) -> Self {
        let count = count.min(SYMBOLS_A_MODEL_HOLDS);
        let mut totals_from = [0i16; TOTALS_HELD];
        for (total, left) in totals_from.iter_mut().zip((1..=count).rev()) {
            *total = i16::try_from(left).unwrap_or(i16::MAX);
        }
        let mut symbols = [0u8; SYMBOLS_A_MODEL_HOLDS];
        for (slot, symbol) in symbols.iter_mut().zip(first_symbol..=u8::MAX) {
            *slot = symbol;
        }
        Self {
            totals_from,
            symbols,
            count,
            shrinks_before_a_sort: SHRINKS_UP_TO_THE_FIRST_SORT,
        }
    }

    pub const fn symbols(&self) -> usize {
        self.count
    }

    pub fn total(&self) -> u32 {
        self.total_from(0)
    }

    pub fn grown_by_the_symbol_at(&mut self, frequency: u32) -> SymbolShare {
        let wanted = i16::try_from(frequency).unwrap_or(i16::MAX);
        let mut above = 0usize;
        let (groups, _) = self.totals_from.as_chunks_mut::<TOTALS_COMPARED_AT_ONCE>();
        for group in groups {
            let mut above_in_the_group = 0i16;
            for total in &mut *group {
                let is_above = i16::from(*total > wanted);
                above_in_the_group = above_in_the_group.wrapping_add(is_above);
                *total = total.wrapping_add(is_above.wrapping_mul(GROWTH_OF_A_DECODED_SYMBOL));
            }
            let above_in_the_group = usize::try_from(above_in_the_group).unwrap_or(0);
            above = above.saturating_add(above_in_the_group);
            if above_in_the_group < TOTALS_COMPARED_AT_ONCE {
                break;
            }
        }
        let place = above.saturating_sub(1);
        SymbolShare {
            symbol: self.symbols.get(place).copied().unwrap_or(0),
            below: self.total_from(above),
            up_to: self
                .total_from(place)
                .saturating_sub(u32::from(GROWTH_OF_A_DECODED_SYMBOL.unsigned_abs())),
        }
    }

    pub fn shrinking_due(&self) -> Shrinking {
        if self.totals_from.first().copied().unwrap_or(0) <= TOTAL_SHRUNK_ABOVE {
            Shrinking::NotDue
        } else if self.shrinks_before_a_sort > 1 {
            Shrinking::Halving
        } else {
            Shrinking::Sorting
        }
    }

    pub fn halve(&mut self) {
        self.shrinks_before_a_sort = self.shrinks_before_a_sort.saturating_sub(1);
        let mut after = 0i16;
        for total in self.totals_from.iter_mut().take(self.count).rev() {
            *total = (*total >> 1).max(after.saturating_add(1));
            after = *total;
        }
    }

    pub fn sort(&mut self) {
        self.shrinks_before_a_sort = SHRINKS_BETWEEN_SORTS;
        let mut ranked = [(0i16, 0u8); SYMBOLS_A_MODEL_HOLDS];
        let totals_after = self.totals_from.iter().skip(1);
        for ((slot, (total, after)), symbol) in ranked
            .iter_mut()
            .zip(self.totals_from.iter().zip(totals_after))
            .zip(&self.symbols)
        {
            let frequency = total.saturating_sub(*after);
            *slot = (frequency.saturating_add(1) >> 1, *symbol);
        }
        let mut unsorted = ranked.get_mut(..self.count).unwrap_or_default();
        while let Some((place, later)) = unsorted.split_first_mut() {
            for candidate in later.iter_mut() {
                if place.0 < candidate.0 {
                    std::mem::swap(place, candidate);
                }
            }
            unsorted = later;
        }
        let mut after = 0i16;
        for ((total, symbol), (frequency, ranked_symbol)) in self
            .totals_from
            .iter_mut()
            .zip(&mut self.symbols)
            .zip(ranked)
            .take(self.count)
            .rev()
        {
            after = after.saturating_add(frequency);
            *total = after;
            *symbol = ranked_symbol;
        }
    }

    fn total_from(&self, place: usize) -> u32 {
        self.totals_from
            .get(place)
            .and_then(|total| u32::try_from(*total).ok())
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::{QuantumModel, Shrinking};

    #[test]
    fn a_fresh_model_gives_every_symbol_one_share_and_the_first_symbol_the_highest() {
        let mut model = QuantumModel::of(64, 64);
        assert_eq!(model.total(), 64);
        let share = model.grown_by_the_symbol_at(63);
        assert_eq!((share.symbol, share.below, share.up_to), (64, 63, 64));
        assert_eq!(model.total(), 72);
        let share = model.grown_by_the_symbol_at(0);
        assert_eq!((share.symbol, share.below, share.up_to), (127, 0, 1));
        assert_eq!(model.total(), 80);
    }

    #[test]
    fn a_model_halves_three_times_then_sorts_its_symbols_by_how_often_they_came() {
        let mut model = QuantumModel::of(0, 7);
        for halved in 0..4 {
            while model.shrinking_due() == Shrinking::NotDue {
                model.grown_by_the_symbol_at(0);
            }
            if halved < 3 {
                assert_eq!(model.shrinking_due(), Shrinking::Halving);
                model.halve();
            }
        }
        assert_eq!(model.shrinking_due(), Shrinking::Sorting);
        model.sort();
        let highest = model.total().saturating_sub(1);
        assert_eq!(model.grown_by_the_symbol_at(highest).symbol, 6);
        assert_eq!(model.shrinking_due(), Shrinking::NotDue);
    }
}
