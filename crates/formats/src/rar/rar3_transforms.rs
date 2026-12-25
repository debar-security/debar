use std::ops::Range;

pub const FILTER_MEMORY_BYTES: usize = 0x4_0004;
pub const FILTERED_BLOCK_BYTES: u32 = 0x4_0000;
const WRITTEN_MASK: u32 = FILTERED_BLOCK_BYTES - 1;
const LARGEST_PREDICTED_BLOCK: u32 = 0x2_0000;
const SMALLEST_CALL_BLOCK: u32 = 4;
const SMALLEST_ITANIUM_BLOCK: u32 = 21;
const SMALLEST_PICTURE_BLOCK: u32 = 3;
const MOST_DELTA_CHANNELS: u32 = 1024;
const MOST_AUDIO_CHANNELS: u32 = 128;
const PICTURE_CHANNELS: usize = 3;
const LAST_GREEN_POSITION: u32 = 2;
const X86_CALL: u8 = 0xe8;
const X86_JUMP: u8 = 0xe9;
const X86_ADDRESS_SPACE: u32 = 0x0100_0000;
const SIGN_BIT: u32 = 0x8000_0000;
const ITANIUM_BUNDLE_BYTES: usize = 16;
const ITANIUM_SLOT_MASKS: [u8; 16] = [4, 4, 6, 6, 0, 0, 7, 7, 4, 4, 0, 0, 4, 4, 0, 0];
const ITANIUM_TEMPLATE_BIAS: u8 = 0x10;
const ITANIUM_TEMPLATE_MASK: u8 = 0x1f;
const ITANIUM_SLOT_BITS: usize = 41;
const ITANIUM_FIRST_SLOT_BIT: usize = 5;
const ITANIUM_OPCODE_AT: usize = 37;
const ITANIUM_BRANCH_OPCODE: u32 = 5;
const ITANIUM_ADDRESS_AT: usize = 13;
const ITANIUM_ADDRESS_BITS: u32 = 20;
const AUDIO_REWEIGHED_EVERY: u32 = 0x20;
const AUDIO_WEIGHT_LOWEST: i32 = -16;
const AUDIO_WEIGHT_HIGHEST: i32 = 16;

const STANDARD_PROGRAMS: [(usize, u32, Program); 6] = [
    (53, 0xad57_6887, Program::X86Calls),
    (57, 0x3cd7_e57e, Program::X86CallsAndJumps),
    (120, 0x3769_893f, Program::Itanium),
    (29, 0x0e06_077d, Program::Delta),
    (149, 0x1c2c_5dc8, Program::Picture),
    (216, 0xbc85_e701, Program::Audio),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Program {
    X86Calls,
    X86CallsAndJumps,
    Itanium,
    Delta,
    Picture,
    Audio,
    Unknown,
}

pub fn program_recognised(code: &[u8]) -> Program {
    let Some((first, rest)) = code.split_first() else {
        return Program::Unknown;
    };
    if rest.iter().fold(0u8, |sum, byte| sum ^ byte) != *first {
        return Program::Unknown;
    }
    let mut crc = flate2::Crc::new();
    crc.update(code);
    let sum = crc.sum();
    STANDARD_PROGRAMS
        .iter()
        .find(|(length, standard_crc, _)| *length == code.len() && *standard_crc == sum)
        .map_or(Program::Unknown, |(_, _, program)| *program)
}

pub struct Registers {
    pub first: u32,
    pub second: u32,
    pub size: u32,
    pub written_count: u32,
}

pub fn filtered(
    program: Program,
    registers: &Registers,
    memory: &mut [u8],
) -> Option<Range<usize>> {
    let size = registers.size;
    let written = usize::try_from(size & WRITTEN_MASK).unwrap_or(0);
    let unconverted = Some(0..written);
    let length = usize::try_from(size).unwrap_or(usize::MAX);
    match program {
        Program::Unknown => None,
        Program::X86Calls | Program::X86CallsAndJumps => {
            if (SMALLEST_CALL_BLOCK..=FILTERED_BLOCK_BYTES).contains(&size) {
                let jumps_too = program == Program::X86CallsAndJumps;
                x86_addresses_made_relative(memory, length, registers.written_count, jumps_too);
            }
            unconverted
        }
        Program::Itanium => {
            if (SMALLEST_ITANIUM_BLOCK..=FILTERED_BLOCK_BYTES).contains(&size) {
                itanium_branches_made_relative(memory, length, registers.written_count);
            }
            unconverted
        }
        Program::Delta | Program::Picture | Program::Audio => {
            let predicted = size <= LARGEST_PREDICTED_BLOCK
                && (size & WRITTEN_MASK).saturating_mul(2) <= FILTERED_BLOCK_BYTES
                && match program {
                    Program::Delta => delta_decoded(memory, length, registers.first),
                    Program::Picture => picture_decoded(memory, length, registers),
                    _ => audio_decoded(memory, length, registers.first),
                };
            if predicted {
                Some(length..length.saturating_add(written))
            } else {
                unconverted
            }
        }
    }
}

fn x86_addresses_made_relative(
    memory: &mut [u8],
    length: usize,
    file_offset: u32,
    jumps_too: bool,
) {
    let mut at = 0usize;
    while at.saturating_add(4) < length {
        let byte = memory.get(at).copied().unwrap_or(0);
        at = at.saturating_add(1);
        if byte != X86_CALL && !(jumps_too && byte == X86_JUMP) {
            continue;
        }
        let offset = u32::try_from(at)
            .unwrap_or(u32::MAX)
            .wrapping_add(file_offset);
        let Some(field) = memory.get_mut(at..at.saturating_add(4)) else {
            return;
        };
        let address = u32::from_le_bytes([
            field.first().copied().unwrap_or(0),
            field.get(1).copied().unwrap_or(0),
            field.get(2).copied().unwrap_or(0),
            field.get(3).copied().unwrap_or(0),
        ]);
        let converted = if address & SIGN_BIT != 0 {
            (address.wrapping_add(offset) & SIGN_BIT == 0)
                .then(|| address.wrapping_add(X86_ADDRESS_SPACE))
        } else {
            (address < X86_ADDRESS_SPACE).then(|| address.wrapping_sub(offset))
        };
        if let Some(converted) = converted {
            field.copy_from_slice(&converted.to_le_bytes());
        }
        at = at.saturating_add(4);
    }
}

fn itanium_branches_made_relative(memory: &mut [u8], length: usize, file_offset: u32) {
    let mut bundle_offset = file_offset >> 4;
    let mut at = 0usize;
    while at < length.saturating_sub(usize::try_from(SMALLEST_ITANIUM_BLOCK).unwrap_or(0)) {
        let template = memory.get(at).copied().unwrap_or(0) & ITANIUM_TEMPLATE_MASK;
        if let Some(index) = template.checked_sub(ITANIUM_TEMPLATE_BIAS) {
            let slots = ITANIUM_SLOT_MASKS
                .get(usize::from(index))
                .copied()
                .unwrap_or(0);
            for slot in 0..3usize {
                if slots & (1 << slot) == 0 {
                    continue;
                }
                let slot_bit = at
                    .saturating_mul(8)
                    .saturating_add(slot.saturating_mul(ITANIUM_SLOT_BITS))
                    .saturating_add(ITANIUM_FIRST_SLOT_BIT);
                if bits_at(memory, slot_bit.saturating_add(ITANIUM_OPCODE_AT), 4)
                    == ITANIUM_BRANCH_OPCODE
                {
                    let address_bit = slot_bit.saturating_add(ITANIUM_ADDRESS_AT);
                    let address = bits_at(memory, address_bit, ITANIUM_ADDRESS_BITS);
                    let relative = address.wrapping_sub(bundle_offset);
                    set_bits_at(memory, address_bit, ITANIUM_ADDRESS_BITS, relative);
                }
            }
        }
        at = at.saturating_add(ITANIUM_BUNDLE_BYTES);
        bundle_offset = bundle_offset.wrapping_add(1);
    }
}

fn bits_at(memory: &[u8], bit: usize, count: u32) -> u32 {
    (0..count).fold(0u32, |value, index| {
        let at = bit.saturating_add(usize::try_from(index).unwrap_or(0));
        let set = memory.get(at / 8).copied().unwrap_or(0) >> (at % 8) & 1;
        value | u32::from(set) << index
    })
}

fn set_bits_at(memory: &mut [u8], bit: usize, count: u32, value: u32) {
    for index in 0..count {
        let at = bit.saturating_add(usize::try_from(index).unwrap_or(0));
        if let Some(byte) = memory.get_mut(at / 8) {
            let mask = 1u8 << (at % 8);
            if value >> index & 1 == 1 {
                *byte |= mask;
            } else {
                *byte &= !mask;
            }
        }
    }
}

fn delta_decoded(memory: &mut [u8], length: usize, channels: u32) -> bool {
    if channels == 0 || channels > MOST_DELTA_CHANNELS {
        return false;
    }
    let stride = usize::try_from(channels).unwrap_or(1);
    let mut from = 0usize;
    for channel in 0..stride.min(length) {
        let mut previous = 0u8;
        for at in (channel..length).step_by(stride) {
            previous = previous.wrapping_sub(memory.get(from).copied().unwrap_or(0));
            from = from.saturating_add(1);
            if let Some(out) = memory.get_mut(length.saturating_add(at)) {
                *out = previous;
            }
        }
    }
    true
}

fn picture_decoded(memory: &mut [u8], length: usize, registers: &Registers) -> bool {
    let width = usize::try_from(registers.first.wrapping_sub(3)).unwrap_or(usize::MAX);
    let size = u32::try_from(length).unwrap_or(u32::MAX);
    if size < SMALLEST_PICTURE_BLOCK || width > length || registers.second > LAST_GREEN_POSITION {
        return false;
    }
    let output = |memory: &[u8], at: usize| {
        memory
            .get(length.saturating_add(at))
            .copied()
            .map_or(0, i32::from)
    };
    let mut from = 0usize;
    for channel in 0..PICTURE_CHANNELS {
        let mut previous = 0i32;
        for at in (channel..length).step_by(PICTURE_CHANNELS) {
            let predicted = if at >= width.saturating_add(PICTURE_CHANNELS) {
                let up = output(memory, at.saturating_sub(width));
                let up_left = output(memory, at.saturating_sub(width).saturating_sub(3));
                let estimate = previous.wrapping_add(up).wrapping_sub(up_left);
                let from_previous = estimate.wrapping_sub(previous).unsigned_abs();
                let from_up = estimate.wrapping_sub(up).unsigned_abs();
                let from_up_left = estimate.wrapping_sub(up_left).unsigned_abs();
                if from_previous <= from_up && from_previous <= from_up_left {
                    previous
                } else if from_up <= from_up_left {
                    up
                } else {
                    up_left
                }
            } else {
                previous
            };
            let input = memory.get(from).copied().map_or(0, i32::from);
            from = from.saturating_add(1);
            let decoded = u8::try_from(predicted.wrapping_sub(input) & 0xff).unwrap_or(0);
            previous = i32::from(decoded);
            if let Some(out) = memory.get_mut(length.saturating_add(at)) {
                *out = decoded;
            }
        }
    }
    let green_from = usize::try_from(registers.second).unwrap_or(0);
    for at in (green_from..length.saturating_sub(2)).step_by(PICTURE_CHANNELS) {
        let base = length.saturating_add(at);
        let green = memory.get(base.saturating_add(1)).copied().unwrap_or(0);
        for colour in [base, base.saturating_add(2)] {
            if let Some(out) = memory.get_mut(colour) {
                *out = out.wrapping_add(green);
            }
        }
    }
    true
}

struct AudioChannel {
    previous: u32,
    previous_delta: i32,
    deltas: [i32; 3],
    weights: [i32; 3],
    errors: [u32; 7],
    count: u32,
}

fn audio_decoded(memory: &mut [u8], length: usize, channels: u32) -> bool {
    if channels == 0 || channels > MOST_AUDIO_CHANNELS {
        return false;
    }
    let stride = usize::try_from(channels).unwrap_or(1);
    let mut from = 0usize;
    for channel in 0..stride.min(length) {
        let mut state = AudioChannel {
            previous: 0,
            previous_delta: 0,
            deltas: [0; 3],
            weights: [0; 3],
            errors: [0; 7],
            count: 0,
        };
        for at in (channel..length).step_by(stride) {
            let input = memory.get(from).copied().unwrap_or(0);
            from = from.saturating_add(1);
            let decoded = state.decoded(input);
            if let Some(out) = memory.get_mut(length.saturating_add(at)) {
                *out = decoded;
            }
        }
    }
    true
}

impl AudioChannel {
    fn decoded(&mut self, input: u8) -> u8 {
        let [first, second, _] = self.deltas;
        self.deltas = [
            self.previous_delta,
            self.previous_delta.wrapping_sub(first),
            second,
        ];
        let estimate = self
            .weights
            .iter()
            .zip(self.deltas)
            .fold(self.previous.wrapping_mul(8), |sum, (weight, delta)| {
                sum.wrapping_add(as_unsigned(weight.wrapping_mul(delta)))
            });
        let predicted = (estimate >> 3) & 0xff;
        let decoded = predicted.wrapping_sub(u32::from(input));
        self.previous_delta = i32::from(signed_byte(decoded.wrapping_sub(self.previous)));
        self.previous = decoded;
        let scaled = i32::from(signed_byte(u32::from(input))).wrapping_mul(8);
        let [delta_1, delta_2, delta_3] = self.deltas;
        let candidates = [
            scaled,
            scaled.wrapping_sub(delta_1),
            scaled.wrapping_add(delta_1),
            scaled.wrapping_sub(delta_2),
            scaled.wrapping_add(delta_2),
            scaled.wrapping_sub(delta_3),
            scaled.wrapping_add(delta_3),
        ];
        for (error, candidate) in self.errors.iter_mut().zip(candidates) {
            *error = error.wrapping_add(candidate.unsigned_abs());
        }
        if self.count.is_multiple_of(AUDIO_REWEIGHED_EVERY) {
            self.reweighed();
        }
        self.count = self.count.wrapping_add(1);
        decoded.to_le_bytes()[0]
    }

    fn reweighed(&mut self) {
        let mut least = 0usize;
        for (index, error) in self.errors.iter().enumerate() {
            if *error < self.errors.get(least).copied().unwrap_or(u32::MAX) {
                least = index;
            }
        }
        self.errors = [0; 7];
        let (weight, raised) = match least {
            1 => (0, false),
            2 => (0, true),
            3 => (1, false),
            4 => (1, true),
            5 => (2, false),
            6 => (2, true),
            _ => return,
        };
        if let Some(weight) = self.weights.get_mut(weight) {
            if raised && *weight < AUDIO_WEIGHT_HIGHEST {
                *weight = weight.saturating_add(1);
            } else if !raised && *weight >= AUDIO_WEIGHT_LOWEST {
                *weight = weight.saturating_sub(1);
            }
        }
    }
}

const fn signed_byte(value: u32) -> i8 {
    i8::from_le_bytes([value.to_le_bytes()[0]])
}

const fn as_unsigned(value: i32) -> u32 {
    u32::from_le_bytes(value.to_le_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(pieces: &[&str]) -> Vec<u8> {
        let text: String = pieces.concat();
        text.as_bytes()
            .chunks(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    fn noise(length: usize, seed: u64) -> Vec<u8> {
        let mut state = seed | 1;
        (0..length)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                u8::try_from(state & 0xff).unwrap()
            })
            .collect()
    }

    fn run(program: Program, input: &[u8], first: u32, second: u32, written_count: u32) -> Vec<u8> {
        let mut memory = vec![0u8; FILTER_MEMORY_BYTES];
        memory[..input.len()].copy_from_slice(input);
        let registers = Registers {
            first,
            second,
            size: u32::try_from(input.len()).unwrap(),
            written_count,
        };
        let range = filtered(program, &registers, &mut memory).unwrap();
        memory[range].to_vec()
    }

    #[test]
    fn x86_call_addresses_are_made_relative_to_the_written_count() {
        let input = hex(&[
            "d3daabe892556b0105555d43dbb685b45b1fef6ce894c3143efe7d25efaae9b439b75a44aa438520",
            "e893d6697bd1361ea46fab42d4f7f29f760008cedd0ef8b1",
        ]);
        assert_eq!(
            run(Program::X86Calls, &input, 0, 0, 100),
            hex(&[
                "d3daabe892556b0105555d43dbb685b45b1fef6ce894c3143efe7d25efaae9b439b75a44aa438520",
                "e893d6697bd1361ea46fab42d4f7f29f760008cedd0ef8b1",
            ])
        );
        assert_eq!(
            run(Program::X86CallsAndJumps, &input, 0, 0, 100),
            hex(&[
                "d3daabe892556b0105555d43dbb685b45b1fef6ce894c3143efe7d25efaae9b439b75a44aa438520",
                "e893d6697bd1361ea46fab42d4f7f29f760008cedd0ef8b1",
            ])
        );
    }

    #[test]
    fn x86_addresses_are_converted_on_each_branch_of_the_rule() {
        let mut input = vec![0x90u8; 32];
        let mut put = |at: usize, opcode: u8, address: u32| {
            input[at] = opcode;
            input[at + 1..at + 5].copy_from_slice(&address.to_le_bytes());
        };
        put(2, 0xe8, 0x10);
        put(8, 0xe8, 0xffff_fff0);
        put(14, 0xe9, 0x20);
        put(20, 0xe8, 0x8000_0000);
        let field = |output: &[u8], at: usize| {
            u32::from_le_bytes(output[at + 1..at + 5].try_into().unwrap())
        };

        let calls = run(Program::X86Calls, &input, 0, 0, 100);
        assert_eq!(field(&calls, 2), 0x10u32.wrapping_sub(103));
        assert_eq!(field(&calls, 8), 0x00ff_fff0);
        assert_eq!(field(&calls, 14), 0x20);
        assert_eq!(field(&calls, 20), 0x8000_0000);

        let jumps = run(Program::X86CallsAndJumps, &input, 0, 0, 100);
        assert_eq!(field(&jumps, 2), 0x10u32.wrapping_sub(103));
        assert_eq!(field(&jumps, 14), 0x20u32.wrapping_sub(115));
    }

    #[test]
    fn itanium_branches_are_made_relative_bundle_by_bundle() {
        assert_eq!(
            run(Program::Itanium, &noise(200, 7), 0, 0, 0x1234),
            hex(&[
                "c7c41fe38245d1a42b45f512bce94aa4e594217b874a22acf3b62151abc051834084876636c2f97a",
                "961381ea11bd5e425e5486513f43bd72c0893800ac6551497def90a7c847fbfe09c9aea7981129d7",
                "786eb227a75abedb9cb97e545c50fab3684aec05b9c091128e115de97e94e9b2eb96ad147a1cb0c7",
                "6c0e9a7df5ac8f44669221635131254b0b3b0bd78679172bc9cecd36a8cbcccd765eb64703a518ba",
                "dd4a4e0270ba559f6652de15172573e73aeebb2420a8e32038162cc4d3d63d837ca08748521a76f2",
            ])
        );
    }

    #[test]
    fn delta_picture_and_audio_blocks_are_predicted_back() {
        assert_eq!(
            run(Program::Delta, &noise(30, 17), 3, 0, 0),
            hex(&["af705656312f9dfa6c699b04399abee3b14c179d9a9ef363f50a84a5fcc4",])
        );
        assert_eq!(
            run(Program::Picture, &noise(120, 11), 15, 1, 0),
            hex(&[
                "35377ae1551f13ea68ed17ee2682c09a8954b04be461a9c533f6a5c8dc71f864a4f2228a7955e845",
                "629c1c350bec5227bf2c9f1d8d46e6ba7b81d732d4be906a4461ee59270244935b77dc0d8976c341",
                "4fb731541bbaaef392a6e42bf969ef14115590860099567fe39db6902a03bf60bae9fabab290f00b",
            ])
        );
        assert_eq!(
            run(Program::Audio, &noise(150, 13), 2, 0, 0),
            hex(&[
                "b33868f9234a7a40d090074dcf1859753b555f7fd29430742b10d04227e97584dec96427f6e6fab1",
                "e75c90bdc3236540cbbc48999cded99a79a459cf0f37b5ae03a041fff7604edf5befceb878effcde",
                "09fc4d43b53288a4c2681058fbd16d414742f05f4b968ab7b01f87d68893ffd30a0e1936e1e618ff",
                "72295a4ea353ecd9ae27869bc314c73fd4c549f41cd184d7b190715bb015",
            ])
        );
    }

    #[test]
    fn a_program_is_recognised_by_its_length_crc_and_first_byte_only() {
        assert_eq!(
            program_recognised(&[0x11 ^ 0x22 ^ 0x33, 0x11, 0x22, 0x33]),
            Program::Unknown
        );
        assert_eq!(program_recognised(&[]), Program::Unknown);
    }

    #[test]
    fn a_standard_block_too_long_to_convert_writes_its_size_modulo_the_filter_memory_unconverted() {
        let mut memory = vec![0xe8u8; FILTER_MEMORY_BYTES];
        let registers = Registers {
            first: 0,
            second: 0,
            size: FILTERED_BLOCK_BYTES + 16,
            written_count: 0,
        };
        let range = filtered(Program::X86Calls, &registers, &mut memory).unwrap();
        assert_eq!(range, 0..16);
        assert!(memory[range].iter().all(|byte| *byte == 0xe8));
        let delta = Registers {
            first: 1,
            size: FILTERED_BLOCK_BYTES,
            ..registers
        };
        assert_eq!(filtered(Program::Delta, &delta, &mut memory), Some(0..0));
    }
}
