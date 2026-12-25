use debar_platform::input::InputError;

use crate::arj::bit_window::BitWindow;
use crate::arj::code_tables::{Branches, CodeTable, Found, NoSuchTable};
use crate::arj::decoding::{Decoding, Ended, PaidFor, UNITS_FOR_A_SYMBOL, units_to_copy};
use crate::arj::sliding_output::{Copied, SlidingOutput, Take};
use crate::module::ModuleError;
use crate::object::Object;

const SYMBOLS: u16 = 510;
const EVERY_SYMBOL: usize = 510;
const FIRST_COPY_SYMBOL: u16 = 256;
const SHORTEST_COPY: u16 = 3;
const LENGTH_SYMBOLS: u16 = 19;
const EVERY_LENGTH_SYMBOL: usize = 19;
const DISTANCE_SYMBOLS: u16 = 17;
const SYMBOL_FIRST_BITS: u32 = 12;
const LENGTH_FIRST_BITS: u32 = 8;
const BLOCK_SIZE_BITS: u32 = 16;
const SYMBOL_COUNT_BITS: u32 = 9;
const LENGTH_COUNT_BITS: u32 = 5;
const SHORT_LENGTH_BITS: u32 = 3;
const LONGEST_SHORT_LENGTH: u32 = 6;
const A_RUN_MAY_FOLLOW_LENGTH: usize = 3;
const MOVES_NO_WINDOW: u32 = 17;
const UNITS_FOR_A_BLOCK: u64 = 256;
const UNITS_FOR_A_SYMBOL_LENGTH: u64 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LengthsOf {
    SymbolLengths,
    Distances,
}

struct HuffmanDecoder<'o> {
    bits: BitWindow<'o>,
    symbols_left: u16,
    symbol_lengths: [u8; EVERY_SYMBOL],
    symbols: CodeTable,
    short_lengths: [u8; EVERY_LENGTH_SYMBOL],
    short_symbols: CodeTable,
    branches: Branches,
    broken: bool,
}

pub fn decode(
    bits: BitWindow<'_>,
    archive: &Object<'_>,
    size: u64,
    mut output: SlidingOutput<'_>,
    take: &mut Take<'_>,
) -> Result<Decoding, ModuleError> {
    let mut decoder = HuffmanDecoder {
        bits,
        symbols_left: 0,
        symbol_lengths: [0; EVERY_SYMBOL],
        symbols: CodeTable::empty(SYMBOL_FIRST_BITS),
        short_lengths: [0; EVERY_LENGTH_SYMBOL],
        short_symbols: CodeTable::empty(LENGTH_FIRST_BITS),
        branches: Branches::none_taken(),
        broken: false,
    };
    let mut paid = PaidFor::nothing();
    let mut ended = Ended::WhereDeclared;
    while !decoder.is_broken() && output.produced() < size {
        paid.spend(UNITS_FOR_A_SYMBOL, archive)?;
        let symbol = decoder.symbol(archive)?;
        if symbol < FIRST_COPY_SYMBOL {
            output.put(u8::try_from(symbol).unwrap_or(0), take)?;
        } else {
            let length = symbol
                .saturating_sub(FIRST_COPY_SYMBOL)
                .saturating_add(SHORTEST_COPY);
            paid.spend(units_to_copy(length), archive)?;
            let distance = decoder.distance()?;
            if output.copy(distance, length, take)? == Copied::FromOutsideTheWindow {
                ended = Ended::Broken;
                break;
            }
        }
    }
    let packed_bytes_taken = decoder.bits.bytes_taken();
    if ended == Ended::WhereDeclared && decoder.is_broken() {
        ended = Ended::Broken;
    } else {
        output.rest(take)?;
    }
    Ok(Decoding {
        ended,
        packed_bytes_taken,
    })
}

impl HuffmanDecoder<'_> {
    const fn is_broken(&self) -> bool {
        self.broken || self.bits.stands_still()
    }

    fn symbol(&mut self, archive: &Object<'_>) -> Result<u16, InputError> {
        if self.symbols_left == 0 {
            archive.work().charge_within_the_budget(UNITS_FOR_A_BLOCK)?;
            self.symbols_left = self.bits.take(BLOCK_SIZE_BITS)?;
            self.read_short_lengths(LengthsOf::SymbolLengths)?;
            self.read_symbol_lengths(archive)?;
            self.read_short_lengths(LengthsOf::Distances)?;
        }
        self.symbols_left = self.symbols_left.wrapping_sub(1);
        let found = self
            .symbols
            .symbol_of(self.bits.shown(), SYMBOLS, &self.branches);
        let Found::Symbol(symbol) = found else {
            self.broken = true;
            return Ok(0);
        };
        self.bits
            .move_on_by(length_at(&self.symbol_lengths, symbol))?;
        Ok(symbol)
    }

    fn distance(&mut self) -> Result<u16, InputError> {
        let found =
            self.short_symbols
                .symbol_of(self.bits.shown(), DISTANCE_SYMBOLS, &self.branches);
        let Found::Symbol(symbol) = found else {
            self.broken = true;
            return Ok(0);
        };
        self.bits
            .move_on_by(length_at(&self.short_lengths, symbol))?;
        let Some(bits) = symbol.checked_sub(1) else {
            return Ok(0);
        };
        let from = 1u16.checked_shl(u32::from(bits)).unwrap_or(0);
        Ok(from.saturating_add(self.bits.take(u32::from(bits))?))
    }

    fn read_short_lengths(&mut self, of: LengthsOf) -> Result<(), InputError> {
        let given = self.bits.take(LENGTH_COUNT_BITS)?;
        if given == 0 {
            let only = self.bits.take(LENGTH_COUNT_BITS)?;
            self.short_lengths.fill(0);
            self.short_symbols.every_code_is(only);
            return Ok(());
        }
        let given = usize::from(given).min(EVERY_LENGTH_SYMBOL);
        let mut at = 0usize;
        while at < given {
            let length = short_length_shown(self.bits.shown());
            let bits = if length <= LONGEST_SHORT_LENGTH {
                SHORT_LENGTH_BITS
            } else {
                length.saturating_sub(SHORT_LENGTH_BITS)
            };
            if bits != MOVES_NO_WINDOW {
                self.bits.move_on_by(bits)?;
            }
            if self.is_broken() {
                return Ok(());
            }
            self.give_short_lengths(&mut at, 1, u8::try_from(length).unwrap_or(u8::MAX));
            if of == LengthsOf::SymbolLengths && at == A_RUN_MAY_FOLLOW_LENGTH {
                let unused = self.bits.take(2)?;
                if self.is_broken() {
                    return Ok(());
                }
                self.give_short_lengths(&mut at, usize::from(unused), 0);
            }
        }
        self.give_short_lengths(&mut at, EVERY_LENGTH_SYMBOL, 0);
        if let Err(NoSuchTable) = self
            .short_symbols
            .filled_from(&self.short_lengths, &mut self.branches)
        {
            self.broken = true;
        }
        Ok(())
    }

    fn give_short_lengths(&mut self, at: &mut usize, count: usize, length: u8) {
        let end = at.saturating_add(count).min(EVERY_LENGTH_SYMBOL);
        if let Some(lengths) = self.short_lengths.get_mut(*at..end) {
            lengths.fill(length);
        }
        *at = end;
    }

    fn read_symbol_lengths(&mut self, archive: &Object<'_>) -> Result<(), InputError> {
        let given = self.bits.take(SYMBOL_COUNT_BITS)?;
        if self.is_broken() {
            return Ok(());
        }
        if given == 0 {
            let only = self.bits.take(SYMBOL_COUNT_BITS)?;
            if self.is_broken() {
                return Ok(());
            }
            self.symbol_lengths.fill(0);
            self.symbols.every_code_is(only);
            return Ok(());
        }
        archive
            .work()
            .charge_within_the_budget(UNITS_FOR_A_SYMBOL_LENGTH.saturating_mul(u64::from(given)))?;
        let given = usize::from(given);
        let mut at = 0usize;
        while at < given {
            let found =
                self.short_symbols
                    .symbol_of(self.bits.shown(), LENGTH_SYMBOLS, &self.branches);
            let Found::Symbol(symbol) = found else {
                self.bits.stand_still();
                return Ok(());
            };
            self.bits
                .move_on_by(length_at(&self.short_lengths, symbol))?;
            if self.is_broken() {
                return Ok(());
            }
            let (count, length) = match symbol {
                0 => (1, 0),
                1 => (self.bits.take(4)?.saturating_add(3), 0),
                2 => (self.bits.take(SYMBOL_COUNT_BITS)?.saturating_add(20), 0),
                longer => (1, longer.saturating_sub(2)),
            };
            if self.is_broken() {
                return Ok(());
            }
            let end = at.saturating_add(usize::from(count));
            let room = self.symbol_lengths.get_mut(at..end.min(EVERY_SYMBOL));
            room.unwrap_or_default()
                .fill(u8::try_from(length).unwrap_or(0));
            if end > EVERY_SYMBOL {
                self.bits.stand_still();
                return Ok(());
            }
            at = end;
        }
        if let Some(rest) = self.symbol_lengths.get_mut(at..) {
            rest.fill(0);
        }
        if let Err(NoSuchTable) = self
            .symbols
            .filled_from(&self.symbol_lengths, &mut self.branches)
        {
            self.broken = true;
        }
        Ok(())
    }
}

fn length_at(lengths: &[u8], symbol: u16) -> u32 {
    lengths
        .get(usize::from(symbol))
        .copied()
        .map_or(0, u32::from)
}

fn short_length_shown(shown: u16) -> u32 {
    let length = u32::from(shown >> 13);
    if length <= LONGEST_SHORT_LENGTH {
        length
    } else {
        shown.leading_ones().saturating_add(4)
    }
}
