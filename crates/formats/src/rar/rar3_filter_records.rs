use crate::rar::rar3_transforms::{Program, program_recognised};

pub const MOST_FILTERS_WAITING: usize = 8193;
const MOST_PROGRAMS: usize = 8193;
pub const PROGRAMS_HELD_BYTES: usize =
    MOST_PROGRAMS.next_power_of_two() * (size_of::<Program>() + size_of::<u32>());
const NUMBER_GIVEN: u8 = 0x80;
const START_PAST_THE_LONGEST_MATCH: u8 = 0x40;
const LENGTH_GIVEN: u8 = 0x20;
const REGISTERS_GIVEN: u8 = 0x10;
const FLAGGED_START_ADDED: u32 = 258;
const REGISTERS: usize = 7;
const REGISTER_MASK_BITS: u32 = 7;
const SIZE_REGISTER: usize = 4;
const LARGEST_PROGRAM: u32 = 0xffff;
const BYTE_BITS: u32 = 8;

pub struct FilterRecord {
    pub program: Program,
    pub start: u32,
    pub length: u32,
    pub registers: [u32; REGISTERS],
    pub discards_the_waiting_filters: bool,
}

pub enum RecordRead {
    Read(FilterRecord),
    EndsTheEntry,
}

pub struct FilterPrograms {
    programs: Vec<Program>,
    lengths: Vec<u32>,
    last_number: usize,
    record: Vec<u8>,
}

impl FilterPrograms {
    pub const fn new() -> Self {
        Self {
            programs: Vec::new(),
            lengths: Vec::new(),
            last_number: 0,
            record: Vec::new(),
        }
    }

    pub fn forget(&mut self) {
        self.programs.clear();
        self.lengths.clear();
        self.last_number = 0;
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
        let read = self.read(flags, &record, bytes.len(), filters_waiting);
        self.record = record;
        read
    }

    fn read(
        &mut self,
        flags: u8,
        record: &[u8],
        record_length: usize,
        filters_waiting: usize,
    ) -> RecordRead {
        let mut bits = RecordBits {
            bytes: record,
            at: 0,
        };
        let mut discards_the_waiting_filters = false;
        let number = if flags & NUMBER_GIVEN == 0 {
            self.last_number
        } else {
            match bits.number() {
                0 => {
                    self.forget();
                    discards_the_waiting_filters = true;
                    0
                }
                given => usize::try_from(given.wrapping_sub(1)).unwrap_or(usize::MAX),
            }
        };
        let waiting = if discards_the_waiting_filters {
            0
        } else {
            filters_waiting
        };
        let new = number == self.programs.len();
        if number > self.programs.len()
            || (new && number >= MOST_PROGRAMS)
            || waiting >= MOST_FILTERS_WAITING
        {
            return RecordRead::EndsTheEntry;
        }
        if new {
            self.programs.push(Program::Unknown);
            self.lengths.push(0);
        }
        self.last_number = number;
        let mut start = bits.number();
        if flags & START_PAST_THE_LONGEST_MATCH != 0 {
            start = start.wrapping_add(FLAGGED_START_ADDED);
        }
        let length = if flags & LENGTH_GIVEN == 0 {
            self.lengths.get(number).copied().unwrap_or(0)
        } else {
            let length = bits.number();
            if let Some(stored) = self.lengths.get_mut(number) {
                *stored = length;
            }
            length
        };
        let mut registers = [0u32; REGISTERS];
        if let Some(size) = registers.get_mut(SIZE_REGISTER) {
            *size = length;
        }
        if flags & REGISTERS_GIVEN != 0 {
            let given = bits.bits(REGISTER_MASK_BITS);
            for (index, register) in registers.iter_mut().enumerate() {
                if given >> index & 1 == 1 {
                    *register = bits.number();
                }
            }
        }
        if new {
            let size = bits.number();
            let room = record_length.saturating_mul(8).saturating_sub(bits.at) / 8;
            if size == 0
                || size > LARGEST_PROGRAM
                || usize::try_from(size).unwrap_or(usize::MAX) > room
            {
                return RecordRead::EndsTheEntry;
            }
            let code: Vec<u8> = (0..size)
                .map(|_| u8::try_from(bits.bits(BYTE_BITS) & 0xff).unwrap_or(0))
                .collect();
            if let Some(program) = self.programs.get_mut(number) {
                *program = program_recognised(&code);
            }
        }
        RecordRead::Read(FilterRecord {
            program: self
                .programs
                .get(number)
                .copied()
                .unwrap_or(Program::Unknown),
            start,
            length,
            registers,
            discards_the_waiting_filters,
        })
    }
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
}
