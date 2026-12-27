use std::ops::Range;

use crate::rar::rar3_audio::audio_decoded;
use crate::rar::rar3_channels::{ChannelCount, delta_decoded};
use crate::rar::rar3_executables::{
    calls_and_jumps_made_relative, calls_made_relative, itanium_calls_made_relative,
};
use crate::rar::rar3_picture::{PictureLayout, picture_decoded};
use crate::rar::rar3_programs::Program;

pub const FILTER_MEMORY_BYTES: usize = 0x4_0004;
pub const BLOCK_ROOM: u32 = 1 << 18;
const MOST_DELTA_CHANNELS: u32 = 1024;
const MOST_AUDIO_CHANNELS: u32 = 128;

#[derive(Debug, Clone, Copy)]
pub struct ProgramRun {
    pub program: Program,
    pub first_parameter: u32,
    pub second_parameter: u32,
    pub bytes: u32,
}

impl ProgramRun {
    pub fn over(&self, memory: &mut [u8], written_before: u32) -> Option<Range<usize>> {
        let in_place = Some(0..usize::try_from(self.bytes % BLOCK_ROOM).unwrap_or(0));
        let (first, second) = (self.first_parameter, self.second_parameter);
        match self.program {
            Program::Unknown => None,
            Program::X86Calls => {
                calls_made_relative(self.whole_block(memory), written_before);
                in_place
            }
            Program::X86CallsAndJumps => {
                calls_and_jumps_made_relative(self.whole_block(memory), written_before);
                in_place
            }
            Program::Itanium => {
                itanium_calls_made_relative(self.whole_block(memory), written_before);
                in_place
            }
            Program::Delta => self
                .decoded_after_its_input(memory, |stored, decoded| {
                    delta_decoded(
                        stored,
                        decoded,
                        ChannelCount::stated(first, MOST_DELTA_CHANNELS)?,
                    );
                    Some(())
                })
                .or(in_place),
            Program::Picture => self
                .decoded_after_its_input(memory, |stored, decoded| {
                    let layout = PictureLayout::of(first, second, stored.len())?;
                    picture_decoded(stored, decoded, &layout);
                    Some(())
                })
                .or(in_place),
            Program::Audio => self
                .decoded_after_its_input(memory, |stored, decoded| {
                    audio_decoded(
                        stored,
                        decoded,
                        ChannelCount::stated(first, MOST_AUDIO_CHANNELS)?,
                    );
                    Some(())
                })
                .or(in_place),
        }
    }

    fn whole_block<'m>(&self, memory: &'m mut [u8]) -> &'m mut [u8] {
        if self.bytes > BLOCK_ROOM {
            return &mut [];
        }
        usize::try_from(self.bytes)
            .ok()
            .and_then(|bytes| memory.get_mut(..bytes))
            .unwrap_or_default()
    }

    fn decoded_after_its_input(
        &self,
        memory: &mut [u8],
        decoding: impl FnOnce(&[u8], &mut [u8]) -> Option<()>,
    ) -> Option<Range<usize>> {
        if self.bytes > BLOCK_ROOM / 2 {
            return None;
        }
        let bytes = usize::try_from(self.bytes).ok()?;
        let (stored, after) = memory.split_at_mut_checked(bytes)?;
        decoding(stored, after.get_mut(..bytes)?)?;
        Some(bytes..bytes.saturating_mul(2))
    }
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
        let run = ProgramRun {
            program,
            first_parameter: first,
            second_parameter: second,
            bytes: u32::try_from(input.len()).unwrap(),
        };
        let range = run.over(&mut memory, written_count).unwrap();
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
    fn a_standard_block_too_long_to_convert_writes_its_size_modulo_the_filter_memory_unconverted() {
        let mut memory = vec![0xe8u8; FILTER_MEMORY_BYTES];
        let calls = ProgramRun {
            program: Program::X86Calls,
            first_parameter: 0,
            second_parameter: 0,
            bytes: BLOCK_ROOM + 16,
        };
        let range = calls.over(&mut memory, 0).unwrap();
        assert_eq!(range, 0..16);
        assert!(memory[range].iter().all(|byte| *byte == 0xe8));
        let delta = ProgramRun {
            program: Program::Delta,
            first_parameter: 1,
            bytes: BLOCK_ROOM,
            ..calls
        };
        assert_eq!(delta.over(&mut memory, 0), Some(0..0));
    }
}
