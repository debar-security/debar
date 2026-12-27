use debar_platform::input::InputError;

use crate::arj::bit_window::{BITS_SHOWN, BitWindow};
use crate::arj::decoding::{Decoding, Ended, PaidFor, UNITS_FOR_A_SYMBOL, units_to_copy};
use crate::arj::sliding_output::{Copied, SlidingOutput, Take};
use crate::module::ModuleError;
use crate::object::Object;

const NARROWEST_LENGTH: u32 = 0;
const WIDEST_LENGTH: u32 = 7;
const NARROWEST_DISTANCE: u32 = 9;
const WIDEST_DISTANCE: u32 = 13;
const LITERAL_BITS: u32 = 8;
const SHORTEST_COPY_LESS_ONE: u16 = 2;

struct BitsAhead<'o> {
    behind: BitWindow<'o>,
    ahead: u16,
    count: u32,
}

impl BitsAhead<'_> {
    fn fill(&mut self) -> Result<(), InputError> {
        self.ahead |= self.behind.shown().checked_shr(self.count).unwrap_or(0);
        self.behind
            .move_on_by(BITS_SHOWN.saturating_sub(self.count))?;
        self.count = BITS_SHOWN;
        Ok(())
    }

    fn take(&mut self, bits: u32) -> Result<u16, InputError> {
        if self.count < bits {
            self.fill()?;
        }
        let value = self
            .ahead
            .checked_shr(BITS_SHOWN.saturating_sub(bits))
            .unwrap_or(0);
        self.ahead = self.ahead.checked_shl(bits).unwrap_or(0);
        self.count = self.count.saturating_sub(bits);
        Ok(value)
    }

    fn number(&mut self, narrowest: u32, widest: u32) -> Result<u16, InputError> {
        let mut width = narrowest;
        let mut from = 0u16;
        while width < widest && self.take(1)? == 1 {
            from = from.saturating_add(1u16.checked_shl(width).unwrap_or(0));
            width = width.saturating_add(1);
        }
        Ok(from.saturating_add(self.take(width)?))
    }
}

pub fn decode(
    bits: BitWindow<'_>,
    archive: &Object<'_>,
    size: u64,
    mut output: SlidingOutput<'_>,
    take: &mut Take<'_>,
) -> Result<Decoding, ModuleError> {
    let mut bits = BitsAhead {
        behind: bits,
        ahead: 0,
        count: 0,
    };
    let mut paid = PaidFor::nothing();
    let mut ended = Ended::WhereDeclared;
    while !bits.behind.stands_still() && output.produced() < size {
        paid.spend(UNITS_FOR_A_SYMBOL, archive)?;
        let number = bits.number(NARROWEST_LENGTH, WIDEST_LENGTH)?;
        if bits.behind.stands_still() {
            break;
        }
        if number == 0 {
            let literal = bits.take(LITERAL_BITS)?;
            if bits.behind.stands_still() {
                break;
            }
            output.put(u8::try_from(literal).unwrap_or(0), take)?;
            continue;
        }
        let distance = bits.number(NARROWEST_DISTANCE, WIDEST_DISTANCE)?;
        if bits.behind.stands_still() {
            break;
        }
        let length = number.saturating_add(SHORTEST_COPY_LESS_ONE);
        paid.spend(units_to_copy(length), archive)?;
        if output.copy(distance, length, take)? == Copied::FromOutsideTheWindow {
            ended = Ended::Broken;
            break;
        }
    }
    if bits.behind.stands_still() {
        ended = Ended::Broken;
    } else {
        output.rest(take)?;
    }
    Ok(Decoding {
        ended,
        packed_bytes_taken: bits.behind.bytes_taken(),
    })
}
