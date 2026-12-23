use std::sync::LazyLock;

use crate::lha::bit_input::BitInput;
use crate::lha::sliding_output::SlidingOutput;
use crate::lha::stopped::Stopped;

pub const LZS_WINDOW_BITS: u32 = 11;
pub const LZ5_WINDOW_BITS: u32 = 12;
pub const UNITS_FOR_A_COMMAND: u64 = 4;
const LZS_STARTS_AT: usize = 2031;
const LZS_LENGTH_BITS: u32 = 4;
const LZS_SHORTEST_COPY: usize = 2;
const LZ5_STARTS_AT: usize = 4078;
const LZ5_SHORTEST_COPY: usize = 3;
const TIMES_EACH_BYTE_IS_REPEATED: usize = 13;
const ZEROS_IN_THE_LZ5_WINDOW: usize = 128;
const BLANKS_IN_THE_LZ5_WINDOW: usize = 110;

pub fn decode_lzs(input: &mut BitInput<'_>, output: &mut SlidingOutput<'_>) -> Result<(), Stopped> {
    output.window_before_the_first_byte(&[], LZS_STARTS_AT);
    while !output.is_whole() {
        output.one_more_command()?;
        if input.bit()? {
            output.put(input.byte()?)?;
        } else {
            let place = input.number(LZS_WINDOW_BITS)?;
            let length = input.number(LZS_LENGTH_BITS)?;
            output.copy_from(place, length.saturating_add(LZS_SHORTEST_COPY))?;
        }
    }
    Ok(())
}

pub fn decode_lz5(input: &mut BitInput<'_>, output: &mut SlidingOutput<'_>) -> Result<(), Stopped> {
    output.window_before_the_first_byte(&LZ5_WINDOW, LZ5_STARTS_AT);
    while !output.is_whole() {
        let mut literals = input.byte()?;
        for _ in 0..u8::BITS {
            output.one_more_command()?;
            if literals & 1 == 1 {
                output.put(input.byte()?)?;
            } else {
                let low = input.number(8)?;
                let high = input.number(4)?;
                let length = input.number(4)?;
                output.copy_from(low | high << 8, length.saturating_add(LZ5_SHORTEST_COPY))?;
            }
            literals >>= 1;
            if output.is_whole() {
                break;
            }
        }
    }
    Ok(())
}

static LZ5_WINDOW: LazyLock<Vec<u8>> = LazyLock::new(|| {
    let every_byte_many_times = (0..=u8::MAX).flat_map(|byte| [byte; TIMES_EACH_BYTE_IS_REPEATED]);
    every_byte_many_times
        .chain(0..=u8::MAX)
        .chain((0..=u8::MAX).rev())
        .chain([0; ZEROS_IN_THE_LZ5_WINDOW])
        .chain([b' '; BLANKS_IN_THE_LZ5_WINDOW])
        .chain([0; 18])
        .collect()
});
