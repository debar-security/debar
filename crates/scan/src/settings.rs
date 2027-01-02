use std::fmt;
use std::sync::Arc;

use debar_formats::{
    DEFAULT_DEEPEST_RTF_OBJECT_DATA, DEFAULT_MOST_EXECUTABLE_IMPORTS, LARGEST_WRITE_PAST_A_LIMIT,
};
use debar_image::{SecondsSinceTheEpoch, SettingInForce};
use debar_matching::{
    DEFAULT_MATCHING_STATE_BYTES, HashSettings, MatchingBounds, TOUCH_MODEL_BYTES,
    UnwantedCategories,
};
use debar_platform::spill::{PAGE_BYTES, SLOTS_PER_STEP, STEP_BYTES};

use crate::byte_store::{CHUNK_LENGTH, KeptBytesSettings};
use crate::process_spill::ProcessSpill;
use crate::scan_time::{
    DEFAULT_LONGEST_CERTIFICATE_TRUST, DEFAULT_LONGEST_PROGRAM_TIME, DEFAULT_LONGEST_SCAN, ScanTime,
};

const MEBIBYTE: u64 = 1024 * 1024;
pub const DEFAULT_LARGEST_FILE: u64 = 100 * MEBIBYTE;
pub const DEFAULT_LARGEST_SCAN: u64 = 400 * MEBIBYTE;
pub const DEFAULT_MOST_FILES: u64 = 10_000;
pub const DEFAULT_DEEPEST_LEVEL: DeepestLevel = DeepestLevel(16);
pub const DEFAULT_MOST_DECODED_SCRIPT_BYTES: u64 = 16 * MEBIBYTE;
pub const LARGEST_VBA_MODULE: u64 = 1024 * MEBIBYTE;
pub const DEFAULT_SECTION_HASH_BYTES_PER_OBJECT_BYTE: u64 = 4;
pub const DEFAULT_MOST_ICON_GROUP_ENTRIES: u64 = 100;
pub const DEFAULT_MOST_PRODUCED_BYTES_HELD: u64 = 16 * MEBIBYTE;
pub const DEFAULT_MOST_SIGNATURE_TRUST_MEMORY: u64 = 256 * 1024;
pub const DEFAULT_MOST_REGENERATED_READING_MEMORY: u64 = 40 * MEBIBYTE;
pub const DEFAULT_LARGEST_DECODER_HISTORY: u64 = 264 * MEBIBYTE;
pub const LARGEST_DECODER_HISTORY_TAKEN: u64 = 1024 * MEBIBYTE;
pub const DEFAULT_LARGEST_SOLID_BLOCKS: u64 = 2 * 1024 * MEBIBYTE;
pub const DEFAULT_MOST_UNCOUNTED_MODULE_OUTPUTS: u64 = 100_000;
pub const DEFAULT_READS_OF_EACH_COUNTED_BYTE: u64 = 8;
pub const DEFAULT_MOST_EXTRA_BYTES_HELD: u64 = 4 * MEBIBYTE;
pub const MOST_EXTRA_BYTES_HELD_TAKEN: u64 = 1024 * MEBIBYTE;
pub const DEFAULT_MOST_EXTRA_FILES: u64 = DEFAULT_MOST_FILES;
pub const DEFAULT_LONGEST_ADDED_SCAN: ScanTime = ScanTime::from_milliseconds(120_000);
pub const DEFAULT_MOST_PROGRAM_WORK: u64 = 1_200_000_000;
pub const DEFAULT_LARGEST_PROGRAM_STATE: u64 = MEBIBYTE;
pub const DEFAULT_MOST_PROGRAM_BUFFER_BYTES: u64 = 128 * MEBIBYTE;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeepestLevel(u32);

impl DeepestLevel {
    pub const DEEPEST_THE_CALL_STACK_HOLDS: u32 = 99;

    #[must_use]
    pub const fn new(level: u32) -> Option<Self> {
        if level > Self::DEEPEST_THE_CALL_STACK_HOLDS {
            return None;
        }
        Some(Self(level))
    }

    #[must_use]
    pub const fn level(self) -> u32 {
        self.0
    }
}

pub const DEFAULT_READ_AHEAD: ReadAhead = ReadAhead(TOUCH_MODEL_BYTES);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadAhead(u64);

impl ReadAhead {
    pub const LEAST: u64 = TOUCH_MODEL_BYTES;
    pub const LARGEST: u64 = 1024 * MEBIBYTE;

    #[must_use]
    pub const fn within_its_bounds(bytes: u64) -> Self {
        if bytes < Self::LEAST {
            return Self(Self::LEAST);
        }
        if bytes > Self::LARGEST {
            return Self(Self::LARGEST);
        }
        Self(bytes)
    }

    #[must_use]
    pub const fn bytes(self) -> u64 {
        self.0
    }

    pub(crate) fn pages(self) -> usize {
        let pages = u64::try_from(PAGE_BYTES)
            .ok()
            .and_then(|page| self.0.checked_div(page))
            .unwrap_or(0);
        usize::try_from(pages).unwrap_or(usize::MAX)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SpillSpace {
    #[default]
    OneScansWorstCase,
    Bounded(u64),
    Unbounded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpillSpaceShortfall {
    pub steps_kept: u64,
    pub steps_one_scan_needs: StepsNeeded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepsNeeded {
    Bounded(u64),
    Unbounded,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Matching {
    #[default]
    FirstMatch,
    EveryMatch,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Facts {
    #[default]
    NotGathered,
    Gathered,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CertificateTrust {
    #[default]
    ByTrustingRules,
    Never,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ValidityMoment {
    #[default]
    ScanTime,
    DatabasesBuildTime,
    Fixed(SecondsSinceTheEpoch),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum NotScannedRecords {
    #[default]
    Kept,
    Dropped,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SignaturePrograms {
    #[default]
    Run,
    NotRun,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum UnsignedPrograms {
    #[default]
    NotRun,
    Run,
}

pub const DEFAULT_LARGEST_PICTURE: u64 = 576 << 20;

pub const DEFAULT_MOST_HELD_FOR_RESULTS: u64 = 16 << 20;

pub const DEFAULT_LARGEST_EMBEDDED_EXECUTABLE: u64 = 40 << 20;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PictureHashes {
    #[default]
    Made,
    NotMade,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ObjectSteps {
    #[default]
    Every,
    RawOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub longest_scan: Option<ScanTime>,
    pub longest_certificate_trust: Option<ScanTime>,
    pub largest_file: Option<u64>,
    pub largest_scan: Option<u64>,
    pub most_files: Option<u64>,
    pub deepest_level: DeepestLevel,
    pub most_decoded_script_bytes: Option<u64>,
    pub largest_page_normalised: Option<u64>,
    pub largest_page_without_tags: Option<u64>,
    pub largest_text_normalised: Option<u64>,
    pub most_produced_bytes_held: Option<u64>,
    pub read_ahead: ReadAhead,
    pub most_signature_trust_memory: Option<u64>,
    pub most_regenerated_reading_memory: Option<u64>,
    pub spill_space: SpillSpace,
    pub largest_decoder_history: u64,
    pub largest_solid_blocks: Option<u64>,
    pub most_uncounted_module_outputs: u64,
    pub reads_of_each_counted_byte: u64,
    pub largest_vba_module: Option<u64>,
    pub section_hash_bytes_per_object_byte: u64,
    pub most_icon_group_entries: u64,
    pub most_executable_imports: u64,
    pub extra_content: ExtraContentLimits,
    pub deepest_rtf_object_data: u64,
    pub most_program_work: Option<u64>,
    pub longest_program_time: Option<ScanTime>,
    pub largest_program_state: Option<u64>,
    pub most_program_buffer_bytes: u64,
    pub largest_picture: Option<u64>,
    pub most_held_for_a_script: Option<u64>,
    pub largest_embedded_executable: Option<u64>,
    pub largest_matching_state: Option<u64>,
    pub most_held_for_results: Option<u64>,
    pub matching: MatchingBounds,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtraContentLimits {
    pub most_bytes_held: u64,
    pub most_files: u64,
    pub longest_added_scan: ScanTime,
}

impl Default for ExtraContentLimits {
    fn default() -> Self {
        Self {
            most_bytes_held: DEFAULT_MOST_EXTRA_BYTES_HELD,
            most_files: DEFAULT_MOST_EXTRA_FILES,
            longest_added_scan: DEFAULT_LONGEST_SCAN,
        }
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            longest_scan: Some(DEFAULT_LONGEST_SCAN),
            longest_certificate_trust: Some(DEFAULT_LONGEST_CERTIFICATE_TRUST),
            largest_file: Some(DEFAULT_LARGEST_FILE),
            largest_scan: Some(DEFAULT_LARGEST_SCAN),
            most_files: Some(DEFAULT_MOST_FILES),
            deepest_level: DEFAULT_DEEPEST_LEVEL,
            most_decoded_script_bytes: Some(DEFAULT_MOST_DECODED_SCRIPT_BYTES),
            largest_page_normalised: None,
            largest_page_without_tags: None,
            largest_text_normalised: None,
            most_produced_bytes_held: Some(DEFAULT_MOST_PRODUCED_BYTES_HELD),
            read_ahead: DEFAULT_READ_AHEAD,
            most_signature_trust_memory: Some(DEFAULT_MOST_SIGNATURE_TRUST_MEMORY),
            most_regenerated_reading_memory: Some(DEFAULT_MOST_REGENERATED_READING_MEMORY),
            spill_space: SpillSpace::OneScansWorstCase,
            largest_decoder_history: DEFAULT_LARGEST_DECODER_HISTORY,
            largest_solid_blocks: Some(DEFAULT_LARGEST_SOLID_BLOCKS),
            most_uncounted_module_outputs: DEFAULT_MOST_UNCOUNTED_MODULE_OUTPUTS,
            reads_of_each_counted_byte: DEFAULT_READS_OF_EACH_COUNTED_BYTE,
            largest_vba_module: Some(LARGEST_VBA_MODULE),
            section_hash_bytes_per_object_byte: DEFAULT_SECTION_HASH_BYTES_PER_OBJECT_BYTE,
            most_icon_group_entries: DEFAULT_MOST_ICON_GROUP_ENTRIES,
            most_executable_imports: DEFAULT_MOST_EXECUTABLE_IMPORTS,
            extra_content: ExtraContentLimits::default(),
            deepest_rtf_object_data: DEFAULT_DEEPEST_RTF_OBJECT_DATA,
            most_program_work: Some(DEFAULT_MOST_PROGRAM_WORK),
            longest_program_time: Some(DEFAULT_LONGEST_PROGRAM_TIME),
            largest_program_state: Some(DEFAULT_LARGEST_PROGRAM_STATE),
            most_program_buffer_bytes: DEFAULT_MOST_PROGRAM_BUFFER_BYTES,
            largest_picture: Some(DEFAULT_LARGEST_PICTURE),
            most_held_for_a_script: Some(DEFAULT_LARGEST_PICTURE),
            largest_embedded_executable: Some(DEFAULT_LARGEST_EMBEDDED_EXECUTABLE),
            largest_matching_state: Some(DEFAULT_MATCHING_STATE_BYTES),
            most_held_for_results: Some(DEFAULT_MOST_HELD_FOR_RESULTS),
            matching: MatchingBounds::default(),
        }
    }
}

#[derive(Clone, Copy)]
pub struct SpillOfTheProcess<'s>(pub &'s Arc<ProcessSpill>);

impl Default for SpillOfTheProcess<'_> {
    fn default() -> Self {
        Self(ProcessSpill::in_the_default_directory())
    }
}

impl fmt::Debug for SpillOfTheProcess<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SpillOfTheProcess")
    }
}

impl PartialEq for SpillOfTheProcess<'_> {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(self.0, other.0)
    }
}

impl Eq for SpillOfTheProcess<'_> {}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScanSettings<'s> {
    pub matching: Matching,
    pub heuristic_precedence: bool,
    pub potentially_unwanted: bool,
    pub unwanted_categories: UnwantedCategories<'s>,
    pub largest_object_for_regular_expressions: Option<u64>,
    pub limits: Limits,
    pub alert_on_limits: bool,
    pub facts: Facts,
    pub not_scanned: NotScannedRecords,
    pub object_steps: ObjectSteps,
    pub validity_moment: ValidityMoment,
    pub certificate_trust: CertificateTrust,
    pub programs: SignaturePrograms,
    pub unsigned_programs: UnsignedPrograms,
    pub picture_hashes: PictureHashes,
    pub spill: SpillOfTheProcess<'s>,
}

impl<'s> ScanSettings<'s> {
    #[must_use]
    pub fn read_allowance(&self) -> u64 {
        self.limits.largest_scan.map_or(u64::MAX, |largest| {
            largest.saturating_mul(self.limits.reads_of_each_counted_byte)
        })
    }

    pub(crate) fn kept_bytes_settings(&self) -> KeptBytesSettings {
        KeptBytesSettings {
            most_held: self.limits.most_produced_bytes_held,
            kept_bound: self.kept_bound(),
            refused_past: self.extent_the_spill_space_keeps(),
            most_buffer_bytes: Some(self.limits.most_program_buffer_bytes),
            largest_buffer: self.limits.largest_file,
            pages_kept_open: self.limits.read_ahead.pages(),
            most_chunks_spilled: self.chunks_the_spill_space_keeps(),
        }
    }

    pub(crate) fn chunks_the_spill_space_keeps(&self) -> Option<u64> {
        match self.limits.spill_space {
            SpillSpace::Bounded(space) => Some((space / STEP_BYTES).saturating_mul(SLOTS_PER_STEP)),
            SpillSpace::OneScansWorstCase | SpillSpace::Unbounded => None,
        }
    }

    #[must_use]
    pub fn spill_space_shortfall(&self) -> Option<SpillSpaceShortfall> {
        let SpillSpace::Bounded(space) = self.limits.spill_space else {
            return None;
        };
        let steps_one_scan_needs = self.steps_one_scan_needs()?;
        let steps_kept = space.checked_div(STEP_BYTES)?;
        match steps_one_scan_needs {
            StepsNeeded::Unbounded => Some(SpillSpaceShortfall {
                steps_kept,
                steps_one_scan_needs,
            }),
            StepsNeeded::Bounded(needed) => (steps_kept < needed).then_some(SpillSpaceShortfall {
                steps_kept,
                steps_one_scan_needs,
            }),
        }
    }

    #[must_use]
    pub fn disk_the_spill_space_lets_one_scan_take(&self) -> Option<u64> {
        let Some(steps_one_scan_needs) = self.steps_one_scan_needs() else {
            return Some(0);
        };
        match (self.limits.spill_space, steps_one_scan_needs) {
            (SpillSpace::Bounded(space), _) => Some(space),
            (SpillSpace::OneScansWorstCase, StepsNeeded::Bounded(needed)) => {
                needed.checked_mul(STEP_BYTES)
            }
            (SpillSpace::OneScansWorstCase, StepsNeeded::Unbounded)
            | (SpillSpace::Unbounded, _) => None,
        }
    }

    fn steps_one_scan_needs(&self) -> Option<StepsNeeded> {
        let chunks_held = self
            .limits
            .most_produced_bytes_held?
            .checked_div(CHUNK_LENGTH)?;
        let Some(kept_bound) = self.kept_bound() else {
            return Some(StepsNeeded::Unbounded);
        };
        Some(StepsNeeded::Bounded(
            kept_bound
                .div_ceil(CHUNK_LENGTH)
                .saturating_sub(chunks_held)
                .div_ceil(SLOTS_PER_STEP),
        ))
    }

    fn extent_the_spill_space_keeps(&self) -> Option<u64> {
        let space = match self.limits.spill_space {
            SpillSpace::Bounded(space) => space,
            SpillSpace::OneScansWorstCase | SpillSpace::Unbounded => return None,
        };
        let chunks_held = self.limits.most_produced_bytes_held? / CHUNK_LENGTH;
        let chunks_spilled = (space / STEP_BYTES).checked_mul(SLOTS_PER_STEP)?;
        chunks_held
            .checked_add(chunks_spilled)?
            .checked_mul(CHUNK_LENGTH)
    }

    #[must_use]
    pub fn kept_bound(&self) -> Option<u64> {
        let limits = &self.limits;
        let levels = u64::from(limits.deepest_level.level()).checked_add(1)?;
        let views_alive_at_once = u64::from(limits.deepest_level.level())
            .checked_div(2)?
            .checked_add(1)?;
        let one_matched_alone = limits.largest_file?;
        let views = views_alive_at_once.checked_mul(limits.largest_file?)?;
        let written_past_limits = levels.checked_mul(LARGEST_WRITE_PAST_A_LIMIT)?;
        let program_buffers = limits
            .most_program_buffer_bytes
            .checked_next_multiple_of(CHUNK_LENGTH)?;
        let auxiliary_content = limits.largest_scan?;
        limits
            .largest_scan?
            .checked_add(views)?
            .checked_add(one_matched_alone)?
            .checked_add(auxiliary_content)?
            .checked_add(program_buffers)?
            .checked_add(written_past_limits)?
            .checked_add(limits.largest_solid_blocks?)
    }

    pub(crate) fn in_force(&self) -> Vec<SettingInForce> {
        let categories_chosen = self.potentially_unwanted
            && matches!(self.unwanted_categories, UnwantedCategories::Containing(_));
        let categories_left_out = self.potentially_unwanted
            && matches!(
                self.unwanted_categories,
                UnwantedCategories::NotContaining(_)
            );
        [
            (
                SettingInForce::EveryMatch,
                self.matching == Matching::EveryMatch,
            ),
            (
                SettingInForce::HeuristicPrecedence,
                self.heuristic_precedence,
            ),
            (SettingInForce::AlertsOnLimits, self.alert_on_limits),
            (
                SettingInForce::ObjectsOpened,
                self.object_steps == ObjectSteps::Every,
            ),
            (
                SettingInForce::PotentiallyUnwanted,
                self.potentially_unwanted,
            ),
            (SettingInForce::UnwantedCategoriesChosen, categories_chosen),
            (
                SettingInForce::UnwantedCategoriesLeftOut,
                categories_left_out,
            ),
            (
                SettingInForce::UnsignedPrograms,
                self.unsigned_programs == UnsignedPrograms::Run,
            ),
        ]
        .into_iter()
        .filter_map(|(setting, is_in_force)| is_in_force.then_some(setting))
        .collect()
    }

    pub(crate) fn hashes(&self) -> HashSettings<'s> {
        HashSettings {
            potentially_unwanted: self.potentially_unwanted,
            unwanted_categories: self.unwanted_categories,
        }
    }
}
