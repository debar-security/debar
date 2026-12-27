use crate::module::ModuleError;
use crate::object::Object;
use crate::rar::rar_bits::PackedBits;
use crate::rar::rar15_numbers::PLACES_IN_THE_FIRST_HALF;
use crate::rar::rar15_use_orders::UseOrder;

const HIGHEST_COUNT_OF_A_FLAG_BYTE: u8 = 255;
const FLAGS_IN_A_BYTE: u32 = 8;
const NO_FLAG_SET: u8 = 0;
const WEIGHT_AT_THE_START: u8 = 128;
const WEIGHT_OF_ONE_OPERATION: u8 = 16;
const WEIGHT_AFTER_OUTGROWING_A_BYTE: u8 = 144;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    Literal,
    LongMatch,
    ShortMatch,
}

#[derive(Clone)]
pub struct Operations {
    flags: Flags,
    literals: u8,
    long_matches: u8,
}

impl Operations {
    pub fn new() -> Self {
        Self {
            flags: Flags {
                order: UseOrder::zero_then_falling(HIGHEST_COUNT_OF_A_FLAG_BYTE),
                byte: NO_FLAG_SET,
                left: 0,
            },
            literals: WEIGHT_AT_THE_START,
            long_matches: WEIGHT_AT_THE_START,
        }
    }

    pub const fn drop_the_flags_left(&mut self) {
        self.flags.left = 0;
    }

    pub const fn at_the_end_of_a_flag_byte(&self) -> bool {
        self.flags.left == 0
    }

    pub fn next(
        &mut self,
        bits: &mut PackedBits<'_>,
        packed: &Object<'_>,
    ) -> Result<Operation, ModuleError> {
        let (favoured, other) = if self.long_matches > self.literals {
            (Operation::LongMatch, Operation::Literal)
        } else {
            (Operation::Literal, Operation::LongMatch)
        };
        for operation in [favoured, other] {
            if self.flags.next(bits, packed)? {
                return Ok(operation);
            }
        }
        Ok(Operation::ShortMatch)
    }

    pub const fn literal_decoded(&mut self) {
        gain_weight(&mut self.literals, &mut self.long_matches);
    }

    pub const fn long_match_decoded(&mut self) {
        gain_weight(&mut self.long_matches, &mut self.literals);
    }
}

const fn gain_weight(decoded: &mut u8, other: &mut u8) {
    if let Some(weight) = decoded.checked_add(WEIGHT_OF_ONE_OPERATION) {
        *decoded = weight;
    } else {
        *decoded = WEIGHT_AFTER_OUTGROWING_A_BYTE;
        *other /= 2;
    }
}

#[derive(Clone)]
struct Flags {
    order: UseOrder,
    byte: u8,
    left: u32,
}

impl Flags {
    fn next(
        &mut self,
        bits: &mut PackedBits<'_>,
        packed: &Object<'_>,
    ) -> Result<bool, ModuleError> {
        if self.left == 0 {
            self.byte = match u8::try_from(PLACES_IN_THE_FIRST_HALF.read_from(bits)?) {
                Ok(place) => self.order.use_at(place, packed)?,
                Err(_) => NO_FLAG_SET,
            };
            self.left = FLAGS_IN_A_BYTE;
        }
        self.left = self.left.saturating_sub(1);
        Ok(self.byte.checked_shr(self.left).unwrap_or(0) & 1 == 1)
    }
}
