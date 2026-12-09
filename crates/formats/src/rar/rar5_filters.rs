const X86_ADDRESS_SPACE: u32 = 0x0100_0000;
const X86_CALL: u8 = 0xe8;
const X86_JUMP: u8 = 0xe9;
const X86_ADDRESS_BYTES: usize = 4;
const ARM_INSTRUCTION_BYTES: usize = 4;
const ARM_BRANCH_WITH_LINK: u8 = 0xeb;
const ARM_OFFSET_BYTES: usize = 3;
const ARM_OFFSET_MASK: u32 = 0x00ff_ffff;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterKind {
    Delta { channels: usize },
    X86Calls,
    X86CallsAndJumps,
    ArmCalls,
}

pub fn filtered(kind: FilterKind, block: &[u8], offset_in_the_file: u64) -> Vec<u8> {
    match kind {
        FilterKind::Delta { channels } => delta_decoded(block, channels),
        FilterKind::X86Calls => x86_addresses_made_relative(block, offset_in_the_file, false),
        FilterKind::X86CallsAndJumps => {
            x86_addresses_made_relative(block, offset_in_the_file, true)
        }
        FilterKind::ArmCalls => arm_branches_made_relative(block, offset_in_the_file),
    }
}

fn delta_decoded(block: &[u8], channels: usize) -> Vec<u8> {
    let mut decoded = vec![0u8; block.len()];
    let mut source = block.iter();
    for channel in 0..channels {
        let mut previous = 0u8;
        for slot in decoded.iter_mut().skip(channel).step_by(channels.max(1)) {
            let Some(difference) = source.next() else {
                return decoded;
            };
            previous = previous.wrapping_sub(*difference);
            *slot = previous;
        }
    }
    decoded
}

fn x86_addresses_made_relative(block: &[u8], offset_in_the_file: u64, jumps_too: bool) -> Vec<u8> {
    let mut decoded = block.to_vec();
    let mut at = 0usize;
    while at.saturating_add(X86_ADDRESS_BYTES) < decoded.len() {
        let opcode = decoded.get(at).copied().unwrap_or(0);
        at = at.saturating_add(1);
        if opcode != X86_CALL && !(jumps_too && opcode == X86_JUMP) {
            continue;
        }
        let Some(field) = decoded.get_mut(at..at.saturating_add(X86_ADDRESS_BYTES)) else {
            break;
        };
        let mut stored = [0u8; X86_ADDRESS_BYTES];
        stored.copy_from_slice(field);
        let address = u32::from_le_bytes(stored);
        let position = position_in_the_address_space(offset_in_the_file, at);
        let restored = if negative(address) {
            (!negative(address.wrapping_add(position)))
                .then(|| address.wrapping_add(X86_ADDRESS_SPACE))
        } else {
            negative(address.wrapping_sub(X86_ADDRESS_SPACE))
                .then(|| address.wrapping_sub(position))
        };
        if let Some(restored) = restored {
            field.copy_from_slice(&restored.to_le_bytes());
        }
        at = at.saturating_add(X86_ADDRESS_BYTES);
    }
    decoded
}

fn position_in_the_address_space(offset_in_the_file: u64, at: usize) -> u32 {
    let position = offset_in_the_file.wrapping_add(u64::try_from(at).unwrap_or(u64::MAX));
    u32::try_from(position & u64::from(X86_ADDRESS_SPACE - 1)).unwrap_or(0)
}

const fn negative(value: u32) -> bool {
    value & 0x8000_0000 != 0
}

fn arm_branches_made_relative(block: &[u8], offset_in_the_file: u64) -> Vec<u8> {
    let mut decoded = block.to_vec();
    let mut at = 0usize;
    for instruction in decoded.as_chunks_mut::<ARM_INSTRUCTION_BYTES>().0 {
        if let [low, middle, high, ARM_BRANCH_WITH_LINK] = instruction {
            let stored = u32::from_le_bytes([*low, *middle, *high, 0]);
            let words_in = offset_in_the_file
                .wrapping_add(u64::try_from(at).unwrap_or(u64::MAX))
                .checked_div(4)
                .unwrap_or(0);
            let restored = stored.wrapping_sub(u32::try_from(words_in & 0xffff_ffff).unwrap_or(0))
                & ARM_OFFSET_MASK;
            let bytes = restored.to_le_bytes();
            if let Some(offset) = instruction.get_mut(..ARM_OFFSET_BYTES)
                && let Some(new) = bytes.get(..ARM_OFFSET_BYTES)
            {
                offset.copy_from_slice(new);
            }
        }
        at = at.saturating_add(ARM_INSTRUCTION_BYTES);
    }
    decoded
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_delta_block_is_rebuilt_channel_by_channel_from_differences() {
        let differences = [
            0u8.wrapping_sub(1),
            0u8.wrapping_sub(1),
            0u8.wrapping_sub(10),
            0u8.wrapping_sub(10),
        ];
        assert_eq!(
            filtered(FilterKind::Delta { channels: 2 }, &differences, 0),
            [1, 10, 2, 20]
        );
        assert_eq!(
            filtered(FilterKind::Delta { channels: 3 }, &[0xff; 4], 0),
            [1, 1, 1, 2]
        );
    }

    #[test]
    fn an_x86_call_address_is_made_relative_to_its_position_in_the_file() {
        let absolute = [0x90, X86_CALL, 0x10, 0, 0, 0, 0x90];
        assert_eq!(
            filtered(FilterKind::X86Calls, &absolute, 0x100),
            [0x90, X86_CALL, 0x0e, 0xff, 0xff, 0xff, 0x90]
        );
        assert_eq!(
            filtered(FilterKind::X86Calls, &[X86_JUMP, 0x10, 0, 0, 0, 0], 0),
            [X86_JUMP, 0x10, 0, 0, 0, 0]
        );
        assert_eq!(
            filtered(
                FilterKind::X86CallsAndJumps,
                &[X86_JUMP, 0x10, 0, 0, 0, 0],
                0
            ),
            [X86_JUMP, 0x0f, 0, 0, 0, 0]
        );
    }

    #[test]
    fn an_x86_address_outside_the_translated_range_is_left_alone() {
        let large = [X86_CALL, 0, 0, 0, 0x01, 0];
        assert_eq!(filtered(FilterKind::X86Calls, &large, 0), large);
        let negative_beyond = [X86_CALL, 0xf0, 0xff, 0xff, 0xff, 0];
        assert_eq!(
            filtered(FilterKind::X86Calls, &negative_beyond, 0),
            negative_beyond
        );
        let negative_within = [X86_CALL, 0xf0, 0xff, 0xff, 0xff, 0];
        assert_eq!(
            filtered(FilterKind::X86Calls, &negative_within, 0x20),
            [X86_CALL, 0xf0, 0xff, 0xff, 0x00, 0]
        );
    }

    #[test]
    fn an_x86_opcode_is_translated_only_when_its_whole_address_lies_in_the_block() {
        let at_the_end = [0x90, X86_CALL, 2, 0, 0, 0];
        assert_eq!(
            filtered(FilterKind::X86Calls, &at_the_end, 0),
            [0x90, X86_CALL, 0, 0, 0, 0]
        );
        let one_short = [0x90, X86_CALL, 2, 0, 0];
        assert_eq!(filtered(FilterKind::X86Calls, &one_short, 0), one_short);
    }

    #[test]
    fn an_arm_branch_offset_is_made_relative_in_words() {
        let branches = [0x10, 0, 0, ARM_BRANCH_WITH_LINK, 0x10, 0, 0, 0xea];
        assert_eq!(
            filtered(FilterKind::ArmCalls, &branches, 8),
            [0x0e, 0, 0, ARM_BRANCH_WITH_LINK, 0x10, 0, 0, 0xea]
        );
        assert_eq!(
            filtered(FilterKind::ArmCalls, &[0, 0, 0, ARM_BRANCH_WITH_LINK], 4),
            [0xff, 0xff, 0xff, ARM_BRANCH_WITH_LINK]
        );
    }
}
