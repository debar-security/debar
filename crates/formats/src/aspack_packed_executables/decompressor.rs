use debar_matching::WorkMeter;

use crate::aspack_packed_executables::block_bits::BlockBits;
use crate::aspack_packed_executables::codes::{CODED_LENGTHS, Codes, Undecoded, found, read_codes};
use crate::packed_executables::working_image::WorkingImage;

pub const DISTANCE_SLOTS: usize = 58;
const LITERALS: u16 = 256;
const CODES_AGAIN: u16 = 720;
const SHORTEST_MATCH: u32 = 2;
const LENGTHS_IN_A_SLOT: u16 = 8;
const LONG_LENGTH: u32 = 9;
const LONG_LENGTH_EXTRA_BITS_AT: u32 = 0x1c;
const DISTANCE_EXTRA_BITS_AT: u32 = 0x38;
const LOW_DISTANCE_BITS: u32 = 3;
const REPEATED_DISTANCES: usize = 3;

pub struct LengthAndDistanceTable {
    pub at: u64,
    pub distance_bases: [u32; DISTANCE_SLOTS],
}

impl LengthAndDistanceTable {
    fn byte(&self, image: &WorkingImage<'_, '_>, index: u32) -> Option<u32> {
        let at = usize::try_from(self.at.checked_add(u64::from(index))?).ok()?;
        image.byte(at).map(u32::from)
    }
}

pub struct Block<'c> {
    pub at: usize,
    pub length: u32,
    pub copy: &'c [u8],
}

struct Decoder<'c, 't> {
    bits: BlockBits<'c>,
    previous: [u8; CODED_LENGTHS],
    table: &'t LengthAndDistanceTable,
    history: [u32; REPEATED_DISTANCES],
}

pub fn decoded_block(
    image: &mut WorkingImage<'_, '_>,
    block: &Block<'_>,
    table: &LengthAndDistanceTable,
    work: &WorkMeter,
) -> Result<(), Undecoded> {
    let mut decoder = Decoder {
        bits: BlockBits::over(block.copy),
        previous: [0; CODED_LENGTHS],
        table,
        history: [0; REPEATED_DISTANCES],
    };
    let mut codes = read_codes(&mut decoder.bits, &mut decoder.previous, work)?;
    let mut written = 0u32;
    while written < block.length {
        let at = found(block.at.checked_add(found(usize::try_from(written).ok())?))?;
        found(decoder.bits.charged_to(image))?;
        let symbol = found(decoder.bits.symbol(&codes.tokens)?)?;
        if symbol < LITERALS {
            found(image.put(at, found(u8::try_from(symbol).ok())?))?;
            written = found(written.checked_add(1))?;
        } else if symbol >= CODES_AGAIN {
            codes = read_codes(&mut decoder.bits, &mut decoder.previous, work)?;
        } else {
            let (distance, length) =
                decoder.repeat(image, &codes, symbol.wrapping_sub(LITERALS))?;
            let left = block.length.wrapping_sub(written);
            if distance == 0 || distance > written || length > left {
                return Err(Undecoded::Damaged);
            }
            let from = found(at.checked_sub(found(usize::try_from(distance).ok())?))?;
            found(image.copy_forward(from, at, found(usize::try_from(length).ok())?))?;
            written = found(written.checked_add(length))?;
        }
    }
    Ok(())
}

impl Decoder<'_, '_> {
    fn repeat(
        &mut self,
        image: &WorkingImage<'_, '_>,
        codes: &Codes,
        match_symbol: u16,
    ) -> Result<(u32, u32), Undecoded> {
        let slot = match_symbol.wrapping_div(LENGTHS_IN_A_SLOT);
        let mut length =
            u32::from(match_symbol.wrapping_rem(LENGTHS_IN_A_SLOT)).wrapping_add(SHORTEST_MATCH);
        if length == LONG_LENGTH {
            let long = u32::from(found(self.bits.symbol(&codes.long_lengths)?)?);
            let extra_bits =
                self.table_byte(image, long.wrapping_add(LONG_LENGTH_EXTRA_BITS_AT))?;
            let extra = found(self.bits.wide(extra_bits))?;
            let base = self.table_byte(image, long)?;
            length = length.wrapping_add(base).wrapping_add(extra);
        }
        let slot_index = usize::from(slot);
        let mut code = found(self.table.distance_bases.get(slot_index).copied())?;
        let extra_bits =
            self.table_byte(image, u32::from(slot).wrapping_add(DISTANCE_EXTRA_BITS_AT))?;
        if !codes.low_bits_coded || extra_bits < LOW_DISTANCE_BITS {
            code = code.wrapping_add(found(self.bits.wide(extra_bits))?);
        } else {
            let high = found(self.bits.wide(extra_bits.wrapping_sub(LOW_DISTANCE_BITS)))?;
            code = code.wrapping_add(high.wrapping_mul(8));
            let low = found(self.bits.symbol(&codes.distance_low_bits)?)?;
            code = code.wrapping_add(u32::from(low));
        }
        Ok((self.distance_of(code).wrapping_add(1), length))
    }

    fn distance_of(&mut self, code: u32) -> u32 {
        let [newest, second, third] = self.history;
        match code {
            0 => newest,
            1 => {
                self.history = [second, newest, third];
                second
            }
            2 => {
                self.history = [third, second, newest];
                third
            }
            _ => {
                let distance = code.wrapping_sub(3);
                self.history = [distance, newest, second];
                distance
            }
        }
    }

    fn table_byte(&self, image: &WorkingImage<'_, '_>, index: u32) -> Result<u32, Undecoded> {
        found(self.table.byte(image, index))
    }
}
