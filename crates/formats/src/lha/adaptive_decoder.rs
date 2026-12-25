use debar_matching::WorkMeter;

use crate::lha::adaptive_code::AdaptiveCode;
use crate::lha::bit_input::BitInput;
use crate::lha::code_table::CodeTable;
use crate::lha::sliding_output::SlidingOutput;
use crate::lha::stopped::Stopped;

pub const LH1_WINDOW_BITS: u32 = 12;
pub const LH2_WINDOW_BITS: u32 = 13;
pub const LH3_WINDOW_BITS: u32 = 13;
pub const UNITS_FOR_A_COMMAND: u64 = 24;
pub const UNITS_FOR_AN_LH3_COMMAND: u64 = 1;
const LH1_COMMANDS: usize = 314;
const LH2_AND_LH3_COMMANDS: usize = 286;
const LAST_LH2_AND_LH3_COMMAND: usize = 285;
const COPIED_BEFORE_THE_COMMANDS: usize = 253;
const LOW_DISTANCE_BITS: u32 = 6;
const HIGH_DISTANCES: usize = 128;
const HIGH_DISTANCE_LOOKUP_BITS: u32 = 8;
const COMMAND_LOOKUP_BITS: u32 = 9;
const UNITS_TO_START: u64 = 1024;
const UNITS_FOR_AN_LH3_BLOCK: u64 = 256;
const LH1_HIGH_DISTANCES: [(u8, usize); 6] = [(3, 1), (4, 3), (5, 8), (6, 12), (7, 24), (8, 16)];
const LH3_HIGH_DISTANCES: [(u8, usize); 7] =
    [(2, 1), (4, 2), (5, 3), (6, 7), (7, 18), (8, 47), (9, 50)];

pub fn decode_lh1(
    input: &mut BitInput<'_>,
    output: &mut SlidingOutput<'_>,
    work: &WorkMeter,
) -> Result<(), Stopped> {
    work.charge_within_the_budget(UNITS_TO_START)?;
    let mut commands = AdaptiveCode::of_equal_symbols(LH1_COMMANDS);
    let mut high_distances = CodeTable::looking_up(HIGH_DISTANCE_LOOKUP_BITS);
    high_distances.gives_by(&lengths_of(&LH1_HIGH_DISTANCES))?;
    while !output.is_whole() {
        output.one_more_command()?;
        let command = commands.symbol(input)?;
        if let Ok(literal) = u8::try_from(command) {
            output.put(literal)?;
            continue;
        }
        let high = usize::from(high_distances.symbol(input)?);
        let distance = distance_of(high, input)?;
        output.copy_back(distance, command.saturating_sub(COPIED_BEFORE_THE_COMMANDS))?;
    }
    Ok(())
}

pub fn decode_lh2(
    input: &mut BitInput<'_>,
    output: &mut SlidingOutput<'_>,
    work: &WorkMeter,
) -> Result<(), Stopped> {
    work.charge_within_the_budget(UNITS_TO_START)?;
    let size = output.left();
    let mut commands = AdaptiveCode::of_equal_symbols(LH2_AND_LH3_COMMANDS);
    let mut high_distances = AdaptiveCode::of_the_first_symbol(HIGH_DISTANCES);
    let mut known = 1usize;
    while !output.is_whole() {
        output.one_more_command()?;
        let command = commands.symbol(input)?;
        if let Ok(literal) = u8::try_from(command) {
            output.put(literal)?;
            continue;
        }
        let length = copied_by(command, input)?;
        let produced = usize::try_from(size.saturating_sub(output.left())).unwrap_or(usize::MAX);
        while known < HIGH_DISTANCES && produced > known << LOW_DISTANCE_BITS {
            high_distances.learn(known);
            known = known.saturating_add(1);
        }
        let high = high_distances.symbol(input)?;
        let distance = distance_of(high, input)?;
        output.copy_back(distance, length)?;
    }
    Ok(())
}

pub fn decode_lh3(
    input: &mut BitInput<'_>,
    output: &mut SlidingOutput<'_>,
    work: &WorkMeter,
) -> Result<(), Stopped> {
    let mut commands = CodeTable::looking_up(COMMAND_LOOKUP_BITS);
    let mut high_distances = CodeTable::looking_up(HIGH_DISTANCE_LOOKUP_BITS);
    let mut commands_left = 0u32;
    while !output.is_whole() {
        while commands_left == 0 {
            work.charge_within_the_budget(UNITS_FOR_AN_LH3_BLOCK)?;
            commands_left = input.bits(16)?;
            read_lh3_commands(&mut commands, input)?;
            read_lh3_high_distances(&mut high_distances, input)?;
        }
        commands_left = commands_left.saturating_sub(1);
        output.one_more_command()?;
        let command = commands.symbol(input)?;
        if let Ok(literal) = u8::try_from(command) {
            output.put(literal)?;
            continue;
        }
        let length = copied_by(usize::from(command), input)?;
        let high = usize::from(high_distances.symbol(input)?);
        let distance = distance_of(high, input)?;
        output.copy_back(distance, length)?;
    }
    Ok(())
}

fn read_lh3_commands(commands: &mut CodeTable, input: &mut BitInput<'_>) -> Result<(), Stopped> {
    let mut lengths = Vec::with_capacity(LH2_AND_LH3_COMMANDS);
    while lengths.len() < LH2_AND_LH3_COMMANDS {
        let length = if input.bit()? {
            input.bits(4)?.saturating_add(1)
        } else {
            0
        };
        lengths.push(u8::try_from(length).unwrap_or(u8::MAX));
        if lengths == [1, 1, 1] {
            commands.gives_only(u16::try_from(input.bits(9)?).unwrap_or(u16::MAX));
            return Ok(());
        }
    }
    commands.gives_by(&lengths)
}

fn read_lh3_high_distances(
    high_distances: &mut CodeTable,
    input: &mut BitInput<'_>,
) -> Result<(), Stopped> {
    if !input.bit()? {
        return high_distances.gives_by(&lengths_of(&LH3_HIGH_DISTANCES));
    }
    let mut lengths = Vec::with_capacity(HIGH_DISTANCES);
    while lengths.len() < HIGH_DISTANCES {
        lengths.push(u8::try_from(input.bits(4)?).unwrap_or(u8::MAX));
        if lengths == [1, 1, 1] {
            high_distances.gives_only(u16::try_from(input.bits(7)?).unwrap_or(u16::MAX));
            return Ok(());
        }
    }
    high_distances.gives_by(&lengths)
}

fn copied_by(command: usize, input: &mut BitInput<'_>) -> Result<usize, Stopped> {
    let more = if command == LAST_LH2_AND_LH3_COMMAND {
        input.number(8)?
    } else {
        0
    };
    Ok(command
        .saturating_sub(COPIED_BEFORE_THE_COMMANDS)
        .saturating_add(more))
}

fn distance_of(high: usize, input: &mut BitInput<'_>) -> Result<usize, Stopped> {
    Ok((high << LOW_DISTANCE_BITS)
        .saturating_add(input.number(LOW_DISTANCE_BITS)?)
        .saturating_add(1))
}

fn lengths_of(runs: &[(u8, usize)]) -> Vec<u8> {
    runs.iter()
        .flat_map(|(length, symbols)| std::iter::repeat_n(*length, *symbols))
        .collect()
}
