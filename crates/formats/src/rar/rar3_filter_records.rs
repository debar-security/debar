use crate::rar::rar3_programs::{Program, program_recognised};
use crate::rar::rar3_transforms::ProgramRun;

pub const MOST_FILTERS_WAITING: usize = 8193;
const MOST_PROGRAMS: usize = 8193;
pub const PROGRAMS_HELD_BYTES: usize =
    MOST_PROGRAMS.next_power_of_two() * size_of::<DefinedProgram>();
const NUMBER_GIVEN: u8 = 0x80;
const START_PAST_THE_LONGEST_MATCH: u8 = 0x40;
const LENGTH_GIVEN: u8 = 0x20;
const REGISTERS_GIVEN: u8 = 0x10;
const FLAGGED_START_ADDED: u32 = 258;
const REGISTER_MASK_BITS: u32 = 7;
const LARGEST_PROGRAM: u32 = 0xffff;
const BYTE_BITS: u32 = 8;
const BITS_IN_A_BYTE: usize = 8;

pub struct FilterRecord {
    pub run: ProgramRun,
    pub start: u32,
    pub length: u32,
    pub discards_the_waiting_filters: bool,
}

pub enum RecordRead {
    Read(FilterRecord),
    EndsTheEntry,
}

pub struct FilterPrograms {
    defined: Vec<DefinedProgram>,
    last_used: usize,
    record: Vec<u8>,
}

struct DefinedProgram {
    program: Program,
    last_length_bytes: [u8; 4],
}

impl DefinedProgram {
    const NOT_YET_READ: Self = Self {
        program: Program::Unknown,
        last_length_bytes: [0; 4],
    };

    const fn last_length(&self) -> u32 {
        u32::from_le_bytes(self.last_length_bytes)
    }

    const fn used_with_length(&mut self, length: u32) {
        self.last_length_bytes = length.to_le_bytes();
    }
}

struct RegistersGiven {
    first: u32,
    second: u32,
    bytes: u32,
}

impl FilterPrograms {
    pub const fn new() -> Self {
        Self {
            defined: Vec::new(),
            last_used: 0,
            record: Vec::new(),
        }
    }

    pub fn forget(&mut self) {
        self.defined.clear();
        self.last_used = 0;
    }

    pub fn entry_ended(&mut self) {
        self.record = Vec::new();
    }

    pub fn record(&mut self, flags: u8, bytes: &[u8], filters_waiting: usize) -> RecordRead {
        if self.record.len() < bytes.len() {
            self.record.resize(bytes.len(), 0);
        }
        if let Some(prefix) = self.record.get_mut(..bytes.len()) {
            prefix.copy_from_slice(bytes);
        }
        let record = std::mem::take(&mut self.record);
        let mut bits = RecordBits {
            bytes: &record,
            at: 0,
        };
        let read = self.read(flags, &mut bits, bytes.len(), filters_waiting);
        self.record = record;
        read.map_or(RecordRead::EndsTheEntry, RecordRead::Read)
    }

    fn read(
        &mut self,
        flags: u8,
        bits: &mut RecordBits<'_>,
        record_bytes: usize,
        filters_waiting: usize,
    ) -> Option<FilterRecord> {
        let number = (flags & NUMBER_GIVEN != 0).then(|| bits.number());
        let discards_the_waiting_filters = number == Some(0);
        if discards_the_waiting_filters {
            self.forget();
        } else if filters_waiting >= MOST_FILTERS_WAITING {
            return None;
        }
        let used = match number {
            None => self.last_used,
            Some(number) => usize::try_from(number.saturating_sub(1)).ok()?,
        };
        let is_new = used == self.defined.len();
        if is_new && used < MOST_PROGRAMS {
            self.defined.push(DefinedProgram::NOT_YET_READ);
        }
        let defined = self.defined.get_mut(used)?;
        self.last_used = used;

        let start = bits.number();
        let start = if flags & START_PAST_THE_LONGEST_MATCH == 0 {
            start
        } else {
            start.wrapping_add(FLAGGED_START_ADDED)
        };
        if flags & LENGTH_GIVEN != 0 {
            defined.used_with_length(bits.number());
        }
        let length = defined.last_length();
        let registers = registers_given(flags, bits, length);
        if is_new {
            defined.program = program_recognised(&bits.program(record_bytes)?);
        }
        Some(FilterRecord {
            run: ProgramRun {
                program: defined.program,
                first_parameter: registers.first,
                second_parameter: registers.second,
                bytes: registers.bytes,
            },
            start,
            length,
            discards_the_waiting_filters,
        })
    }
}

fn registers_given(flags: u8, bits: &mut RecordBits<'_>, length: u32) -> RegistersGiven {
    let mut registers = RegistersGiven {
        first: 0,
        second: 0,
        bytes: length,
    };
    if flags & REGISTERS_GIVEN != 0 {
        let given = bits.bits(REGISTER_MASK_BITS);
        for register in (0..REGISTER_MASK_BITS).filter(|register| given >> register & 1 == 1) {
            let value = bits.number();
            match register {
                0 => registers.first = value,
                1 => registers.second = value,
                4 => registers.bytes = value,
                _ => {}
            }
        }
    }
    registers
}

struct RecordBits<'b> {
    bytes: &'b [u8],
    at: usize,
}

impl RecordBits<'_> {
    fn bits(&mut self, count: u32) -> u32 {
        let value = (0..count).fold(0u32, |value, index| {
            let bit = self.at.saturating_add(usize::try_from(index).unwrap_or(0));
            let byte = self.bytes.get(bit / 8).copied().unwrap_or(0);
            value.wrapping_shl(1) | u32::from(byte >> 7usize.saturating_sub(bit % 8) & 1)
        });
        self.at = self.at.saturating_add(usize::try_from(count).unwrap_or(0));
        value
    }

    fn number(&mut self) -> u32 {
        match self.bits(2) {
            0 => self.bits(4),
            1 => match self.bits(4) {
                0 => 0xffff_ff00 | self.bits(8),
                high => high.wrapping_shl(4) | self.bits(4),
            },
            2 => self.bits(16),
            _ => self.bits(32),
        }
    }
    fn program(&mut self, record_bytes: usize) -> Option<Vec<u8>> {
        let size = self.number();
        let whole_bytes_left = record_bytes
            .saturating_mul(BITS_IN_A_BYTE)
            .saturating_sub(self.at)
            / BITS_IN_A_BYTE;
        let fits = (1..=LARGEST_PROGRAM).contains(&size)
            && usize::try_from(size).is_ok_and(|size| size <= whole_bytes_left);
        fits.then(|| {
            (0..size)
                .map(|_| self.bits(BYTE_BITS).to_le_bytes()[0])
                .collect()
        })
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_defined_program_and_its_last_length_are_held_in_five_bytes() {
        assert_eq!(size_of::<super::DefinedProgram>(), 5);
    }
}
