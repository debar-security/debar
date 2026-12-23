use debar_matching::WorkMeter;

use crate::lha::bit_input::BitInput;
use crate::lha::code_table::CodeTable;
use crate::lha::sliding_output::SlidingOutput;
use crate::lha::stopped::Stopped;

const COMMAND_COUNT_BITS: u32 = 16;
const LENGTH_COUNT_BITS: u32 = 5;
const SHORT_LENGTH_BITS: u32 = 3;
const LENGTHS_BEFORE_THE_SKIP: usize = 3;
const SKIP_BITS: u32 = 2;
const EVERY_LENGTH_SYMBOL: usize = 20;
const COMMAND_SYMBOL_BITS: u32 = 9;
const FIRST_COPY_COMMAND: u16 = 256;
const COMMAND_LOOKUP_BITS: u32 = 9;
const SMALL_LOOKUP_BITS: u32 = 7;
const UNITS_FOR_A_BLOCK: u64 = 128;
const UNITS_FOR_A_LENGTH: u64 = 3;
pub const UNITS_FOR_A_COMMAND: u64 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockForm {
    pub window_bits: u32,
    commands: usize,
    position_count_bits: u32,
    positions: usize,
    counts: Counts,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Counts {
    Common,
    OfLhark,
}

impl BlockForm {
    pub const LH4_AND_LH5: Self = Self {
        window_bits: 13,
        commands: 510,
        position_count_bits: 4,
        positions: 14,
        counts: Counts::Common,
    };
    pub const LH6_AND_LH7: Self = Self {
        window_bits: 16,
        position_count_bits: 5,
        positions: 17,
        ..Self::LH4_AND_LH5
    };
    pub const LHX: Self = Self {
        window_bits: 19,
        position_count_bits: 5,
        positions: 20,
        ..Self::LH4_AND_LH5
    };
    pub const LH7_OF_LHARK: Self = Self {
        window_bits: 16,
        commands: 289,
        position_count_bits: 6,
        positions: 32,
        counts: Counts::OfLhark,
    };

    fn copied_by(self, command: u16, input: &mut BitInput<'_>) -> Result<usize, Stopped> {
        const FIRST_WITH_BITS: usize = 264;
        const LONGEST: usize = 288;
        const COPY_OF_THE_LAST_COMMAND: usize = 514;
        const SHORTEST_COPY: usize = 3;
        let command = usize::from(command);
        let after_the_shortest = command.saturating_sub(usize::from(FIRST_COPY_COMMAND));
        match self.counts {
            Counts::Common => Ok(after_the_shortest.saturating_add(SHORTEST_COPY)),
            Counts::OfLhark if command < FIRST_WITH_BITS => {
                Ok(after_the_shortest.saturating_add(SHORTEST_COPY))
            }
            Counts::OfLhark if command >= LONGEST => Ok(COPY_OF_THE_LAST_COMMAND),
            Counts::OfLhark => {
                let bits = u32::try_from(command.saturating_sub(260) / 4).unwrap_or(0);
                let base = (4 | (command & 3)).checked_shl(bits).unwrap_or(0);
                Ok(base
                    .saturating_add(input.number(bits)?)
                    .saturating_add(SHORTEST_COPY))
            }
        }
    }

    fn distance_of(self, position: u16, input: &mut BitInput<'_>) -> Result<usize, Stopped> {
        let position = usize::from(position);
        let (direct, bits, base) = match self.counts {
            Counts::Common => (2, position.saturating_sub(1), 1),
            Counts::OfLhark => (4, position.saturating_sub(2) / 2, 2 | (position & 1)),
        };
        if position < direct {
            return Ok(position.saturating_add(1));
        }
        let bits = u32::try_from(bits).unwrap_or(u32::MAX);
        Ok(base
            .checked_shl(bits)
            .unwrap_or(0)
            .saturating_add(input.number(bits)?)
            .saturating_add(1))
    }
}

struct Blocks {
    form: BlockForm,
    commands_left: u32,
    lengths: Vec<u8>,
    length_symbols: CodeTable,
    commands: CodeTable,
    positions: CodeTable,
}

pub fn decode(
    form: BlockForm,
    input: &mut BitInput<'_>,
    output: &mut SlidingOutput<'_>,
    work: &WorkMeter,
) -> Result<(), Stopped> {
    let mut blocks = Blocks {
        form,
        commands_left: 0,
        lengths: Vec::with_capacity(form.commands),
        length_symbols: CodeTable::looking_up(SMALL_LOOKUP_BITS),
        commands: CodeTable::looking_up(COMMAND_LOOKUP_BITS),
        positions: CodeTable::looking_up(SMALL_LOOKUP_BITS),
    };
    while !output.is_whole() {
        while blocks.commands_left == 0 {
            blocks.next_block(input, work)?;
        }
        blocks.commands_left = blocks.commands_left.saturating_sub(1);
        output.one_more_command()?;
        let command = blocks.commands.symbol(input)?;
        if let Ok(literal) = u8::try_from(command) {
            output.put(literal)?;
            continue;
        }
        let length = form.copied_by(command, input)?;
        let position = blocks.positions.symbol(input)?;
        let distance = form.distance_of(position, input)?;
        output.copy_back(distance, length)?;
    }
    Ok(())
}

impl Blocks {
    fn next_block(&mut self, input: &mut BitInput<'_>, work: &WorkMeter) -> Result<(), Stopped> {
        work.charge_within_the_budget(UNITS_FOR_A_BLOCK)?;
        self.commands_left = input.bits(COMMAND_COUNT_BITS)?;
        self.read_length_symbols(input)?;
        self.read_commands(input, work)?;
        self.read_positions(input)
    }

    fn read_length_symbols(&mut self, input: &mut BitInput<'_>) -> Result<(), Stopped> {
        let given = input.number(LENGTH_COUNT_BITS)?;
        if given == 0 {
            self.length_symbols
                .gives_only(symbol(input, LENGTH_COUNT_BITS)?);
            return Ok(());
        }
        if !(LENGTHS_BEFORE_THE_SKIP..=EVERY_LENGTH_SYMBOL).contains(&given) {
            return Err(Stopped::AtDamage);
        }
        self.lengths.clear();
        while self.lengths.len() < given {
            self.lengths.push(short_length(input)?);
            if self.lengths.len() == LENGTHS_BEFORE_THE_SKIP {
                self.unused(input.number(SKIP_BITS)?);
                if self.lengths.len() > given {
                    return Err(Stopped::AtDamage);
                }
            }
        }
        self.length_symbols.gives_by(&self.lengths)
    }

    fn read_commands(&mut self, input: &mut BitInput<'_>, work: &WorkMeter) -> Result<(), Stopped> {
        let given = input.number(COMMAND_SYMBOL_BITS)?;
        if given == 0 {
            self.commands
                .gives_only(symbol(input, COMMAND_SYMBOL_BITS)?);
            return Ok(());
        }
        if given > self.form.commands {
            return Err(Stopped::AtDamage);
        }
        work.charge_within_the_budget(
            UNITS_FOR_A_LENGTH.saturating_mul(u64::try_from(given).unwrap_or(u64::MAX)),
        )?;
        self.lengths.clear();
        while self.lengths.len() < given {
            match self.length_symbols.symbol(input)? {
                0 => self.unused(1),
                1 => self.unused(input.number(4)?.saturating_add(3)),
                2 => self.unused(input.number(9)?.saturating_add(20)),
                longer => self
                    .lengths
                    .push(u8::try_from(longer.saturating_sub(2)).unwrap_or(u8::MAX)),
            }
        }
        self.lengths.truncate(given);
        self.commands.gives_by(&self.lengths)
    }

    fn read_positions(&mut self, input: &mut BitInput<'_>) -> Result<(), Stopped> {
        let count_bits = self.form.position_count_bits;
        let given = input.number(count_bits)?;
        if given == 0 {
            self.positions.gives_only(symbol(input, count_bits)?);
            return Ok(());
        }
        if given > self.form.positions {
            return Err(Stopped::AtDamage);
        }
        self.lengths.clear();
        while self.lengths.len() < given {
            self.lengths.push(short_length(input)?);
        }
        self.positions.gives_by(&self.lengths)
    }

    fn unused(&mut self, symbols: usize) {
        self.lengths
            .resize(self.lengths.len().saturating_add(symbols), 0);
    }
}

fn symbol(input: &mut BitInput<'_>, bits: u32) -> Result<u16, Stopped> {
    Ok(u16::try_from(input.bits(bits)?).unwrap_or(u16::MAX))
}

fn short_length(input: &mut BitInput<'_>) -> Result<u8, Stopped> {
    let length = input.bits(SHORT_LENGTH_BITS)?;
    let mut length = u8::try_from(length).unwrap_or(u8::MAX);
    if length == 7 {
        while input.bit()? {
            length = length.checked_add(1).ok_or(Stopped::AtDamage)?;
        }
    }
    Ok(length)
}
