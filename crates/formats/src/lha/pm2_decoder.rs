use debar_matching::WorkMeter;

use crate::lha::bit_input::BitInput;
use crate::lha::code_table::CodeTable;
use crate::lha::recency_list::RecencyList;
use crate::lha::sliding_output::SlidingOutput;
use crate::lha::stopped::Stopped;

pub const WINDOW_BITS: u32 = 13;
pub const UNITS_FOR_A_COMMAND: u64 = 8;
const UNITS_FOR_TABLES: u64 = 128;
const LOOKUP_BITS: u32 = 7;
const COMMANDS: usize = 29;
const FEWEST_COMMANDS_WITH_POSITIONS: usize = 10;
const FIRST_COPY_COMMAND: usize = 8;
const COPY_COMMAND_OF_256_BYTES: usize = 20;
const DISTANCE_BITS_OF_A_SHORT_COPY: u32 = 6;
const TABLES_EVERY: u64 = 4096;
const LITERALS: [(usize, u32); 8] = [
    (0, 3),
    (8, 3),
    (16, 4),
    (32, 5),
    (64, 5),
    (96, 5),
    (128, 6),
    (192, 6),
];
const LONG_COPIES: [(usize, u32); 6] = [(17, 3), (25, 3), (33, 5), (65, 6), (129, 7), (256, 0)];

struct Tables {
    commands: CodeTable,
    positions: CodeTable,
    positions_follow: bool,
    next_at: u64,
}

pub fn decode(
    input: &mut BitInput<'_>,
    output: &mut SlidingOutput<'_>,
    work: &WorkMeter,
) -> Result<(), Stopped> {
    let size = output.left();
    let mut recent = RecencyList::before_the_first_byte();
    let mut tables = Tables {
        commands: CodeTable::looking_up(LOOKUP_BITS),
        positions: CodeTable::looking_up(LOOKUP_BITS),
        positions_follow: false,
        next_at: 0,
    };
    input.bit()?;
    while !output.is_whole() {
        if size.saturating_sub(output.left()) >= tables.next_at {
            work.charge_within_the_budget(UNITS_FOR_TABLES)?;
            tables.read_next(input)?;
        }
        output.one_more_command()?;
        let command = usize::from(tables.commands.symbol(input)?);
        if let Some((first, bits)) = LITERALS.get(command) {
            let byte = recent.at(first.saturating_add(input.number(*bits)?));
            output.put(byte)?;
            recent.moved_to_the_front(byte);
            continue;
        }
        let copy = command.saturating_sub(FIRST_COPY_COMMAND);
        let length = match LONG_COPIES.get(copy.wrapping_sub(15)) {
            Some((shortest, bits)) => shortest.saturating_add(input.number(*bits)?),
            None => copy.saturating_add(2),
        };
        let distance = tables.distance(copy, input)?;
        for _ in 0..length {
            if output.is_whole() {
                break;
            }
            let byte = output.byte_back(distance);
            output.put(byte)?;
            recent.moved_to_the_front(byte);
        }
    }
    Ok(())
}

impl Tables {
    fn read_next(&mut self, input: &mut BitInput<'_>) -> Result<(), Stopped> {
        match self.next_at {
            0 => {
                self.read_commands(input)?;
                self.read_positions(5, input)?;
                self.next_at = 1024;
            }
            1024 => {
                self.read_positions(6, input)?;
                self.next_at = 2048;
            }
            2048 => {
                self.read_positions(7, input)?;
                self.next_at = TABLES_EVERY;
            }
            at => {
                let new_commands = input.bit()?;
                if new_commands {
                    self.read_commands(input)?;
                }
                if new_commands || at == TABLES_EVERY {
                    self.read_positions(8, input)?;
                }
                self.next_at = at.saturating_add(TABLES_EVERY);
            }
        }
        Ok(())
    }

    fn read_commands(&mut self, input: &mut BitInput<'_>) -> Result<(), Stopped> {
        let given = input.number(5)?;
        let shortest = input.bits(3)?;
        if given > COMMANDS {
            return Err(Stopped::AtDamage);
        }
        self.positions_follow =
            given >= FEWEST_COMMANDS_WITH_POSITIONS && !(given == COMMANDS && shortest == 0);
        if shortest == 0 {
            let only = given.checked_sub(1).ok_or(Stopped::AtDamage)?;
            self.commands
                .gives_only(u16::try_from(only).unwrap_or(u16::MAX));
            return Ok(());
        }
        let bits = input.bits(3)?;
        let mut lengths = Vec::with_capacity(given);
        for _ in 0..given {
            let length = match input.bits(bits)? {
                0 => 0,
                longer => shortest.saturating_add(longer).saturating_sub(1),
            };
            lengths.push(u8::try_from(length).unwrap_or(u8::MAX));
        }
        self.commands.gives_by(&lengths)
    }

    fn read_positions(
        &mut self,
        positions: usize,
        input: &mut BitInput<'_>,
    ) -> Result<(), Stopped> {
        if !self.positions_follow {
            return Ok(());
        }
        let mut lengths = Vec::with_capacity(positions);
        for _ in 0..positions {
            lengths.push(u8::try_from(input.bits(3)?).unwrap_or(u8::MAX));
        }
        let mut used = (0u16..).zip(&lengths).filter(|(_, length)| **length > 0);
        match (used.next(), used.next()) {
            (None, _) => self.positions.gives_nothing(),
            (Some((only, _)), None) => self.positions.gives_only(only),
            (Some(_), Some(_)) => return self.positions.gives_by(&lengths),
        }
        Ok(())
    }

    fn distance(&self, copy: usize, input: &mut BitInput<'_>) -> Result<usize, Stopped> {
        if copy == 0 {
            return Ok(input
                .number(DISTANCE_BITS_OF_A_SHORT_COPY)?
                .saturating_add(1));
        }
        if copy == COPY_COMMAND_OF_256_BYTES {
            return Ok(1);
        }
        let position = u32::from(self.positions.symbol(input)?);
        let bits = position.saturating_add(5);
        Ok(if position == 0 {
            input.number(DISTANCE_BITS_OF_A_SHORT_COPY)?
        } else {
            1usize
                .checked_shl(bits)
                .unwrap_or(0)
                .saturating_add(input.number(bits)?)
        }
        .saturating_add(1))
    }
}
