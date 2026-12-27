use crate::module::ModuleError;

const X86_FILE_LENGTH: i32 = 1 << 24;
const X86_CALL: u8 = 0xe8;
const X86_JUMP: u8 = 0xe9;
const X86_TARGET_BYTES: u64 = 4;
const ARM_INSTRUCTION_BYTES: u64 = 4;
const ARM_BRANCH_WITH_LINK: u8 = 0xeb;
const ARM_OFFSET_MASK: u32 = 0x00ff_ffff;
const DELTA_CHANNEL_SLOTS: usize = 32;
const FILTERED_CHUNK: usize = 0x1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterKind {
    Delta { channels: usize },
    X86Calls,
    X86CallsAndJumps,
    ArmCalls,
}

pub type Emit<'e> = dyn FnMut(&[u8]) -> Result<(), ModuleError> + 'e;

pub fn emit_filtered(
    kind: FilterKind,
    block: &dyn Fn(u64) -> u8,
    length: u64,
    offset_in_the_file: u64,
    emit: &mut Emit<'_>,
) -> Result<(), ModuleError> {
    let mut chunked = Chunked::for_a_block_of(length, emit);
    match kind {
        FilterKind::Delta { channels } => delta_decoded(block, length, channels, &mut chunked)?,
        FilterKind::X86Calls => {
            x86_targets_made_relative(
                block,
                length,
                offset_in_the_file,
                &[X86_CALL],
                &mut chunked,
            )?;
        }
        FilterKind::X86CallsAndJumps => {
            x86_targets_made_relative(
                block,
                length,
                offset_in_the_file,
                &[X86_CALL, X86_JUMP],
                &mut chunked,
            )?;
        }
        FilterKind::ArmCalls => {
            arm_branches_made_relative(block, length, offset_in_the_file, &mut chunked)?;
        }
    }
    chunked.flush()
}

struct Chunked<'c, 'e> {
    held: Vec<u8>,
    emit: &'c mut Emit<'e>,
}

impl<'c, 'e> Chunked<'c, 'e> {
    fn for_a_block_of(length: u64, emit: &'c mut Emit<'e>) -> Self {
        let most_held =
            usize::try_from(length).map_or(FILTERED_CHUNK, |length| length.min(FILTERED_CHUNK));
        Self {
            held: Vec::with_capacity(most_held),
            emit,
        }
    }

    fn push(&mut self, byte: u8) -> Result<(), ModuleError> {
        if self.held.len() == FILTERED_CHUNK {
            self.flush()?;
        }
        self.held.push(byte);
        Ok(())
    }

    fn push_all(&mut self, bytes: &[u8]) -> Result<(), ModuleError> {
        bytes.iter().try_for_each(|byte| self.push(*byte))
    }

    fn flush(&mut self) -> Result<(), ModuleError> {
        if !self.held.is_empty() {
            (self.emit)(&self.held)?;
        }
        self.held.clear();
        Ok(())
    }
}

fn delta_decoded(
    block: &dyn Fn(u64) -> u8,
    length: u64,
    channels: usize,
    out: &mut Chunked<'_, '_>,
) -> Result<(), ModuleError> {
    let channels = channels.clamp(1, DELTA_CHANNEL_SLOTS);
    let stride = u64::try_from(channels).unwrap_or(1);
    let mut first_difference = [0u64; DELTA_CHANNEL_SLOTS];
    let mut next = 0u64;
    for (channel, first) in (0u64..).zip(first_difference.iter_mut().take(channels)) {
        *first = next;
        let positions = length.saturating_sub(channel).div_ceil(stride);
        next = next.saturating_add(positions);
    }
    let mut previous = [0u8; DELTA_CHANNEL_SLOTS];
    for at in 0..length {
        let channel = usize::try_from(at.checked_rem(stride).unwrap_or(0)).unwrap_or(0);
        let source = first_difference
            .get(channel)
            .copied()
            .unwrap_or(0)
            .saturating_add(at.checked_div(stride).unwrap_or(0));
        if let Some(value) = previous.get_mut(channel) {
            *value = value.wrapping_sub(block(source));
            out.push(*value)?;
        }
    }
    Ok(())
}

fn x86_targets_made_relative(
    block: &dyn Fn(u64) -> u8,
    length: u64,
    offset_in_the_file: u64,
    opcodes: &[u8],
    out: &mut Chunked<'_, '_>,
) -> Result<(), ModuleError> {
    let mut at = 0u64;
    while at < length {
        let byte = block(at);
        out.push(byte)?;
        at = at.saturating_add(1);
        if opcodes.contains(&byte) && length.saturating_sub(at) >= X86_TARGET_BYTES {
            let stored = [0u64, 1, 2, 3].map(|byte| block(at.saturating_add(byte)));
            let place = x86_place_of(offset_in_the_file.wrapping_add(at));
            let target = x86_target_from(place, i32::from_le_bytes(stored));
            out.push_all(&target.to_le_bytes())?;
            at = at.saturating_add(X86_TARGET_BYTES);
        }
    }
    Ok(())
}

fn x86_place_of(offset_in_the_file: u64) -> i32 {
    offset_in_the_file
        .checked_rem(u64::from(X86_FILE_LENGTH.unsigned_abs()))
        .and_then(|place| i32::try_from(place).ok())
        .unwrap_or(0)
}

fn x86_target_from(place: i32, stored: i32) -> i32 {
    let start_of_the_file = place.saturating_neg();
    if (0..X86_FILE_LENGTH).contains(&stored) {
        stored.saturating_sub(place)
    } else if (start_of_the_file..0).contains(&stored) {
        stored.saturating_add(X86_FILE_LENGTH)
    } else {
        stored
    }
}

fn arm_branches_made_relative(
    block: &dyn Fn(u64) -> u8,
    length: u64,
    offset_in_the_file: u64,
    out: &mut Chunked<'_, '_>,
) -> Result<(), ModuleError> {
    let mut at = 0u64;
    while at.saturating_add(ARM_INSTRUCTION_BYTES) <= length {
        let [low, middle, high, opcode] =
            [0u64, 1, 2, 3].map(|byte| block(at.saturating_add(byte)));
        if opcode == ARM_BRANCH_WITH_LINK {
            let stored = u32::from_le_bytes([low, middle, high, 0]);
            let words_in = offset_in_the_file.wrapping_add(at) / ARM_INSTRUCTION_BYTES;
            let restored = stored.wrapping_sub(u32::try_from(words_in & 0xffff_ffff).unwrap_or(0))
                & ARM_OFFSET_MASK;
            let [low, middle, high, _] = restored.to_le_bytes();
            out.push_all(&[low, middle, high, opcode])?;
        } else {
            out.push_all(&[low, middle, high, opcode])?;
        }
        at = at.saturating_add(ARM_INSTRUCTION_BYTES);
    }
    while at < length {
        out.push(block(at))?;
        at = at.saturating_add(1);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filtered(kind: FilterKind, block: &[u8], offset_in_the_file: u64) -> Vec<u8> {
        let mut decoded = Vec::new();
        let source = |at: u64| {
            usize::try_from(at)
                .ok()
                .and_then(|at| block.get(at))
                .copied()
                .unwrap_or(0)
        };
        let length = u64::try_from(block.len()).unwrap();
        emit_filtered(kind, &source, length, offset_in_the_file, &mut |bytes| {
            decoded.extend_from_slice(bytes);
            Ok(())
        })
        .unwrap();
        decoded
    }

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
        assert_eq!(
            filtered(FilterKind::Delta { channels: 32 }, &[0xff; 3], 0),
            [1, 1, 1]
        );
    }

    #[test]
    fn a_filtered_block_longer_than_one_chunk_is_emitted_whole() {
        let block = vec![0xffu8; FILTERED_CHUNK * 2 + 3];
        let decoded = filtered(FilterKind::Delta { channels: 1 }, &block, 0);
        assert_eq!(decoded.len(), block.len());
        assert_eq!(
            decoded.last(),
            Some(&u8::try_from((block.len()) % 256).unwrap())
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
        let branches = [0x10, 0, 0, ARM_BRANCH_WITH_LINK, 0x10, 0, 0, 0xea, 7];
        assert_eq!(
            filtered(FilterKind::ArmCalls, &branches, 8),
            [0x0e, 0, 0, ARM_BRANCH_WITH_LINK, 0x10, 0, 0, 0xea, 7]
        );
        assert_eq!(
            filtered(FilterKind::ArmCalls, &[0, 0, 0, ARM_BRANCH_WITH_LINK], 4),
            [0xff, 0xff, 0xff, ARM_BRANCH_WITH_LINK]
        );
        let too_short_for_an_instruction = [0x10, 0, ARM_BRANCH_WITH_LINK];
        assert_eq!(
            filtered(FilterKind::ArmCalls, &too_short_for_an_instruction, 4),
            too_short_for_an_instruction
        );
    }

    #[test]
    fn a_filtered_block_is_handed_on_a_chunk_at_a_time() {
        let mut chunks = Vec::new();
        emit_filtered(
            FilterKind::Delta { channels: 1 },
            &|_| 0,
            10_000,
            0,
            &mut |bytes| {
                chunks.push(bytes.len());
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(chunks, [4096, 4096, 1808]);
    }

    #[test]
    fn a_filter_holds_no_more_than_its_block_or_a_chunk() {
        for (length, most) in [(1, 64), (u64::MAX, 4096)] {
            let mut emit = |_: &[u8]| Ok(());
            let held = Chunked::for_a_block_of(length, &mut emit).held.capacity();
            assert!(held <= most, "{length}: {held}");
        }
    }
}
