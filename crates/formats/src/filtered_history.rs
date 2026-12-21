use debar_platform::input::InputError;

use crate::branch_checkpoints::{BranchCheckpoints, CHECKPOINT_SPACING, X86_BRANCH_BYTES};
use crate::branch_conversion::{BUNDLE_BYTES, BranchesConverted};
use crate::lzma_decoder::{EarlierOutput, EarlierRead, LONGEST_EARLIER_READ};
use crate::lzma_history::{OutputKept, OutputSoFar};

pub const LARGEST_DELTA_DISTANCE: usize = 256;

#[derive(Debug)]
pub enum FilterUndone {
    NoFilter,
    Delta(usize),
    Branches(BranchesConverted),
    SequentialBranches(BranchCheckpoints),
}

pub struct FilteredOutputKept<'p, K: OutputSoFar + ?Sized> {
    pub kept: OutputKept<'p, K>,
    pub filter: &'p FilterUndone,
}

impl<K: OutputSoFar + ?Sized> EarlierOutput for FilteredOutputKept<'_, K> {
    type Error = InputError;

    fn read(&mut self, position: u64, into: &mut [u8]) -> Result<EarlierRead, InputError> {
        match self.filter {
            FilterUndone::NoFilter => self.kept.read(position, into),
            FilterUndone::Delta(distance) => self.read_undoing_the_delta(position, *distance, into),
            FilterUndone::Branches(converted) => {
                self.read_converting_the_branches_back(position, *converted, into)
            }
            FilterUndone::SequentialBranches(checkpoints) => {
                self.read_converting_back_from_a_checkpoint(position, checkpoints, into)
            }
        }
    }
}

impl<K: OutputSoFar + ?Sized> FilteredOutputKept<'_, K> {
    fn read_converting_back_from_a_checkpoint(
        &mut self,
        position: u64,
        checkpoints: &BranchCheckpoints,
        into: &mut [u8],
    ) -> Result<EarlierRead, InputError> {
        let Some(from) = checkpoints.resume_point_before(position) else {
            return Ok(EarlierRead::NotKept);
        };
        let lookahead = u64::try_from(X86_BRANCH_BYTES.saturating_sub(1)).unwrap_or(u64::MAX);
        let end = u64::try_from(into.len())
            .ok()
            .and_then(|length| position.checked_add(length))
            .and_then(|end| end.checked_add(lookahead));
        let mut kept = [0u8; CHECKPOINT_SPACING + 2 * X86_BRANCH_BYTES + LONGEST_EARLIER_READ];
        let Some(kept) = end
            .and_then(|end| end.checked_sub(from.at()))
            .and_then(|length| usize::try_from(length).ok())
            .and_then(|length| kept.get_mut(..length))
        else {
            return Ok(EarlierRead::NotKept);
        };
        if self.kept.read(from.at(), kept)? == EarlierRead::NotKept {
            return Ok(EarlierRead::NotKept);
        }
        let converted = u64::try_from(kept.len()).unwrap_or(u64::MAX);
        self.kept.codec.history_converted_back(converted)?;
        checkpoints.convert_back(from, kept);
        let Some(wanted) = usize::try_from(position.saturating_sub(from.at()))
            .ok()
            .and_then(|skipped| {
                skipped
                    .checked_add(into.len())
                    .and_then(|end| kept.get(skipped..end))
            })
        else {
            return Ok(EarlierRead::NotKept);
        };
        into.copy_from_slice(wanted);
        Ok(EarlierRead::Read)
    }

    fn read_converting_the_branches_back(
        &mut self,
        position: u64,
        converted: BranchesConverted,
        into: &mut [u8],
    ) -> Result<EarlierRead, InputError> {
        let unit = u64::try_from(converted.branches.unit_bytes()).unwrap_or(u64::MAX);
        let first_unit_at = position
            .checked_div(unit)
            .and_then(|units| units.checked_mul(unit))
            .unwrap_or(position);
        let end = u64::try_from(into.len())
            .ok()
            .and_then(|length| position.checked_add(length))
            .and_then(|end| end.checked_next_multiple_of(unit));
        let mut kept = [0u8; LONGEST_EARLIER_READ + 2 * BUNDLE_BYTES];
        let Some(kept) = end
            .and_then(|end| end.checked_sub(first_unit_at))
            .and_then(|length| usize::try_from(length).ok())
            .and_then(|length| kept.get_mut(..length))
        else {
            return Ok(EarlierRead::NotKept);
        };
        if self.kept.read(first_unit_at, kept)? == EarlierRead::NotKept {
            return Ok(EarlierRead::NotKept);
        }
        converted.convert_back(first_unit_at, kept);
        let Some(wanted) = usize::try_from(position.saturating_sub(first_unit_at))
            .ok()
            .and_then(|skipped| {
                skipped
                    .checked_add(into.len())
                    .and_then(|end| kept.get(skipped..end))
            })
        else {
            return Ok(EarlierRead::NotKept);
        };
        into.copy_from_slice(wanted);
        Ok(EarlierRead::Read)
    }

    fn read_undoing_the_delta(
        &mut self,
        position: u64,
        distance: usize,
        into: &mut [u8],
    ) -> Result<EarlierRead, InputError> {
        let before = usize::try_from(position)
            .unwrap_or(usize::MAX)
            .min(distance);
        let mut kept = [0u8; LARGEST_DELTA_DISTANCE + LONGEST_EARLIER_READ];
        let Some(kept) = before
            .checked_add(into.len())
            .and_then(|length| kept.get_mut(..length))
        else {
            return Ok(EarlierRead::NotKept);
        };
        let from = position.saturating_sub(u64::try_from(before).unwrap_or(u64::MAX));
        if self.kept.read(from, kept)? == EarlierRead::NotKept {
            return Ok(EarlierRead::NotKept);
        }
        for (index, slot) in into.iter_mut().enumerate() {
            let at_in_kept = before.saturating_add(index);
            let content = kept.get(at_in_kept).copied().unwrap_or(0);
            let added = at_in_kept
                .checked_sub(distance)
                .and_then(|earlier| kept.get(earlier))
                .copied()
                .unwrap_or(0);
            *slot = content.wrapping_sub(added);
        }
        Ok(EarlierRead::Read)
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]

    use debar_matching::{Codec, WorkMeter};
    use lzma_rust2::FilterConfig;
    use lzma_rust2::filter::StreamFilter;

    use super::{FilterUndone, FilteredOutputKept};
    use crate::branch_conversion::{BranchesConverted, LocalBranches};
    use crate::byte_store::{ProducedInMemory, Production as _};
    use crate::codec_input::CodecInput;
    use crate::lzma_decoder::{EarlierOutput as _, EarlierRead};
    use crate::lzma_history::OutputKept;

    #[test]
    fn delta_filtered_content_is_read_back_as_the_lzma2_output_it_was_filtered_from() {
        let distance = 7;
        let before_the_block = b"an earlier block".to_vec();
        let lzma2_output: Vec<u8> = (0..5000u32)
            .map(|at| u8::try_from(at * 31 % 251).unwrap())
            .collect();
        let mut filtered = lzma2_output.clone();
        for at in distance..filtered.len() {
            filtered[at] = filtered[at].wrapping_add(filtered[at - distance]);
        }
        let mut kept_so_far = ProducedInMemory::default();
        kept_so_far.write(&before_the_block).unwrap();
        kept_so_far.write(&filtered).unwrap();
        let codec = CodecInput::new(Codec::Lzma, WorkMeter::unlimited());
        let mut kept = FilteredOutputKept {
            kept: OutputKept {
                kept_so_far: &kept_so_far,
                output_starts_at: u64::try_from(before_the_block.len()).unwrap(),
                codec: &codec,
            },
            filter: &FilterUndone::Delta(distance),
        };
        for (position, length) in [(0, 3), (0, 20), (4, 10), (7, 1), (1000, 274), (4726, 274)] {
            let mut read = vec![0; length];
            assert_eq!(
                kept.read(u64::try_from(position).unwrap(), &mut read)
                    .unwrap(),
                EarlierRead::Read
            );
            assert_eq!(
                read,
                lzma2_output[position..position + length],
                "at {position}"
            );
        }
    }

    #[test]
    fn branch_converted_content_is_read_back_as_the_lzma2_output_it_was_converted_from() {
        let start = 0x0004_0000;
        let before_the_block = b"an earlier block".to_vec();
        let lzma2_output: Vec<u8> = (0..5003u32)
            .map(|at| {
                if at % 4 == 3 && at % 12 != 3 {
                    0xEB
                } else {
                    u8::try_from(at * 37 % 251).unwrap()
                }
            })
            .collect();
        let mut kept_content = lzma2_output.clone();
        let mut filter = StreamFilter::new(&FilterConfig::new_bcj_arm(start)).unwrap();
        filter.decode(&mut kept_content);
        assert_ne!(kept_content, lzma2_output);
        let mut kept_so_far = ProducedInMemory::default();
        kept_so_far.write(&before_the_block).unwrap();
        kept_so_far.write(&kept_content).unwrap();
        let codec = CodecInput::new(Codec::Lzma, WorkMeter::unlimited());
        let mut kept = FilteredOutputKept {
            kept: OutputKept {
                kept_so_far: &kept_so_far,
                output_starts_at: u64::try_from(before_the_block.len()).unwrap(),
                codec: &codec,
            },
            filter: &FilterUndone::Branches(BranchesConverted {
                branches: LocalBranches::Arm,
                start,
            }),
        };
        for (position, length) in [(0, 3), (1, 20), (6, 274), (1001, 274), (4725, 274)] {
            let mut read = vec![0; length];
            assert_eq!(
                kept.read(u64::try_from(position).unwrap(), &mut read)
                    .unwrap(),
                EarlierRead::Read
            );
            assert_eq!(
                read,
                lzma2_output[position..position + length],
                "at {position}"
            );
        }
    }
}
