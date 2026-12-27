use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::ops::{ControlFlow, Range};
use std::sync::atomic::{AtomicBool, Ordering};

use sha2::{Digest as _, Sha256};
use zerocopy::FromBytes;

use crate::builder::provenance_code;
use crate::certificate_rules::{CertificateRules, CertificateTrust};
use crate::container_signatures::ContainerSignatures;
use crate::engine_alerts::{EngineAlert, EngineAlerts};
use crate::engine_features::EngineFeatures;
use debar_platform::checked_automata::CheckedAutomata;

use crate::archive_passwords::ArchivePasswords;
use crate::expression_automata::{AUTOMATON_ALIGNMENT, AutomatonMalformed, InPlaceAutomaton};
use crate::hash_partition::{HashPartition, HeldHashPartition, PartitionKey, PartitionMalformed};
use crate::icon_signatures::{self, IconGroups};
use crate::layout::{
    BYTE_ORDER_MARK, CHECKSUM_LENGTH, DatabaseEntry, DirectoryEntry, Header, LAYOUT_VERSION, MAGIC,
    SECTION_ALIGNMENT, SectionKind,
};
use crate::logical_group::{LogicalGroup, LogicalGroupMalformed};
use crate::macro_subsignatures::{MacroSubsignatures, MacrosMalformed};
use crate::model::{Category, HashPurpose, Indicator, UnwantedCategory};
use crate::model::{DatabaseRecord, Placement, Provenance, SignatureGroup, SignatureName};
use crate::names::{NameId, NamesMalformed, NamesView};
use crate::object_kind::ObjectKind;
use crate::object_kinds::{KindsMalformed, ObjectKinds};
use crate::pattern_group::{
    GroupMalformed, PatternGroup, PatternSignatureId, PatternSignatureRecord, ProgramId,
    RecordedOutcome,
};
use crate::plug_in_subsignatures::{PlugInSubsignatures, PlugInsMalformed};
use crate::seconds_since_the_epoch::SecondsSinceTheEpoch;
use crate::selection_filters::{self, FiltersMalformed, SelectionFilter};
use crate::signature_programs::{ProgramIndex, SignaturePrograms};
use crate::signatures_left_out::{self, SignaturesLeftOut};
use crate::switched_off::{self, SwitchedOffByALine};
use crate::top_level_domains::TopLevelDomains;
use crate::type_magic::{MagicMalformed, TypeMagic};
use crate::unwanted_categories::{CategoriesMalformed, UnwantedCategories};
use crate::url_rules::UrlRules;

#[derive(Debug, PartialEq, Eq)]
pub enum ImageError {
    TooShort,
    NotAnImage,
    UnsupportedLayout {
        found: u32,
    },
    ForeignByteOrder,
    LengthDisagrees {
        recorded: u64,
        actual: usize,
    },
    HeaderChecksumMismatch,
    SectionOutsideTheImage {
        index: usize,
    },
    SectionMisplaced {
        index: usize,
    },
    UnknownSection {
        index: usize,
        kind: u32,
    },
    SectionMissing {
        kind: SectionKind,
        qualifier: u32,
    },
    SectionChecksumMismatch {
        kind: SectionKind,
        qualifier: u32,
    },
    DatabasesMalformed,
    HashPartitionMalformed {
        key: PartitionKey,
        reason: PartitionMalformed,
    },
    NamesMalformed(NamesMalformed),
    PatternGroupMalformed {
        group: SignatureGroup,
        reason: GroupMalformed,
    },
    LogicalGroupMalformed {
        group: SignatureGroup,
        reason: LogicalGroupMalformed,
    },
    MacrosMalformed {
        group: SignatureGroup,
        reason: MacrosMalformed,
    },
    ObjectKindsMalformed(KindsMalformed),
    TypeMagicMalformed(MagicMalformed),
    UnwantedCategoriesMalformed(CategoriesMalformed),
    SelectionFiltersMalformed(FiltersMalformed),
    PlugInsMalformed {
        group: SignatureGroup,
        reason: PlugInsMalformed,
    },
    ContainerSignaturesMalformed,
    CarriedSectionMalformed(SectionKind),
    RecognitionPriorityShared {
        first: ObjectKind,
        second: ObjectKind,
        priority: u32,
    },
}

impl fmt::Display for ImageError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PlugInsMalformed { group, reason } => write!(
                formatter,
                "the regular expressions, byte comparisons or image hashes of group {} are malformed: {reason:?}",
                group.0
            ),
            Self::RecognitionPriorityShared {
                first,
                second,
                priority,
            } => write!(
                formatter,
                "the kinds {first:?} and {second:?}, both found by type signatures, share the recognition priority {priority}"
            ),
            Self::CarriedSectionMalformed(kind) => {
                write!(formatter, "the {kind:?} section is malformed")
            }
            Self::ContainerSignaturesMalformed => {
                write!(formatter, "the container signatures are malformed")
            }
            Self::TooShort => write!(formatter, "the file is shorter than an image header"),
            Self::NotAnImage => write!(formatter, "the file is not a Debar image"),
            Self::UnsupportedLayout { found } => write!(
                formatter,
                "the image has layout version {found}; this build reads version {LAYOUT_VERSION}; run `debar update`, or debar-compiler on a folder of your own, to compile the databases again"
            ),
            Self::ForeignByteOrder => write!(formatter, "the image's byte-order mark is wrong"),
            Self::LengthDisagrees { recorded, actual } => write!(
                formatter,
                "the image records a length of {recorded} bytes but is {actual} bytes long"
            ),
            Self::HeaderChecksumMismatch => write!(
                formatter,
                "the image's header and section directory do not match their checksum"
            ),
            Self::SectionOutsideTheImage { index } => {
                write!(formatter, "section {index} lies outside the image")
            }
            Self::SectionMisplaced { index } => write!(
                formatter,
                "section {index} does not start on a page boundary after the previous one"
            ),
            Self::UnknownSection { index, kind } => {
                write!(formatter, "section {index} has unknown kind {kind}")
            }
            Self::SectionMissing { kind, qualifier } => {
                write!(
                    formatter,
                    "the image has no {kind:?} section {qualifier:#x}"
                )
            }
            Self::SectionChecksumMismatch { kind, qualifier } => write!(
                formatter,
                "the {kind:?} section {qualifier:#x} does not match its checksum"
            ),
            Self::DatabasesMalformed => write!(formatter, "the databases section is malformed"),
            Self::HashPartitionMalformed { key, reason } => {
                write!(formatter, "the hash table {key:?} is malformed: {reason:?}")
            }
            Self::NamesMalformed(reason) => {
                write!(formatter, "the names section is malformed: {reason:?}")
            }
            Self::PatternGroupMalformed { group, reason } => write!(
                formatter,
                "the pattern signatures of group {} are malformed: {reason:?}",
                group.0
            ),
            Self::LogicalGroupMalformed { group, reason } => write!(
                formatter,
                "the logical signatures of group {} are malformed: {reason:?}",
                group.0
            ),
            Self::MacrosMalformed { group, reason } => write!(
                formatter,
                "the macro subsignatures of group {} are malformed: {reason:?}",
                group.0
            ),
            Self::ObjectKindsMalformed(reason) => {
                write!(formatter, "the object kinds are malformed: {reason:?}")
            }
            Self::TypeMagicMalformed(reason) => {
                write!(formatter, "the type magic is malformed: {reason:?}")
            }
            Self::SelectionFiltersMalformed(reason) => {
                write!(formatter, "the selection filters are malformed: {reason:?}")
            }
            Self::UnwantedCategoriesMalformed(reason) => write!(
                formatter,
                "the categories of potentially unwanted signatures are malformed: {reason:?}"
            ),
        }
    }
}

impl std::error::Error for ImageError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectionExtent {
    pub kind: SectionKind,
    pub qualifier: u32,
    pub range: Range<usize>,
    pub item_count: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DetectsOnlyWith {
    PotentiallyUnwantedSignatures,
    UnsignedPrograms,
}

const fn needed_by(category: Category) -> Option<DetectsOnlyWith> {
    match category {
        Category::Malware => None,
        Category::PotentiallyUnwanted => Some(DetectsOnlyWith::PotentiallyUnwantedSignatures),
    }
}

type SignatureVisitor<'v> = dyn FnMut(Option<DetectsOnlyWith>) -> ControlFlow<()> + 'v;

pub struct Image<'m> {
    bytes: &'m [u8],
    digest: &'m [u8],
    sections: Vec<SectionExtent>,
    sections_by_kind: Vec<SectionFound>,
    automata: CheckedAutomata<'m>,
    hash_partitions: Vec<HeldHashPartition<'m>>,
    programs: Option<ProgramIndex<'m>>,
    type_reaches: Vec<TypeReach>,
    type_anchor_reach: u64,
    type_magic: Option<TypeMagic<'m>>,
    archive_passwords: Option<ArchivePasswords<'m>>,
    object_kinds: Option<ObjectKinds<'m>>,
    kinds_within_their_matching_counts:
        [AtomicBool; ObjectKind::ALL.len() * SelectionShape::ALL.len()],
}

struct SectionFound {
    kind: SectionKind,
    qualifier: u32,
    range: Range<usize>,
}

fn sections_by_kind(sections: &[SectionExtent]) -> Vec<SectionFound> {
    let mut found: Vec<SectionFound> = sections
        .iter()
        .map(|extent| SectionFound {
            kind: extent.kind,
            qualifier: extent.qualifier,
            range: extent.range.clone(),
        })
        .collect();
    found.sort_by_key(|section| (section.kind, section.qualifier));
    found
}

#[derive(Debug, Clone, Copy)]
struct TypeReach {
    required: Option<ObjectKind>,
    lag: u64,
}

pub const DECLARED_LENGTH_PREFIX_BYTES: usize = size_of::<Header>();

#[must_use]
pub fn declared_image_length(prefix: &[u8]) -> Option<u64> {
    let (header, _) = Header::ref_from_prefix(prefix).ok()?;
    (header.magic == MAGIC).then(|| header.file_length.get())
}

impl<'m> Image<'m> {
    pub fn open(bytes: &'m [u8]) -> Result<Self, ImageError> {
        let (header, rest) = Header::ref_from_prefix(bytes).map_err(|_| ImageError::TooShort)?;
        if header.magic != MAGIC {
            return Err(ImageError::NotAnImage);
        }
        if header.layout_version.get() != LAYOUT_VERSION {
            return Err(ImageError::UnsupportedLayout {
                found: header.layout_version.get(),
            });
        }
        if header.byte_order.get() != BYTE_ORDER_MARK {
            return Err(ImageError::ForeignByteOrder);
        }
        if usize::try_from(header.file_length.get()).ok() != Some(bytes.len()) {
            return Err(ImageError::LengthDisagrees {
                recorded: header.file_length.get(),
                actual: bytes.len(),
            });
        }
        let section_count =
            usize::try_from(header.section_count.get()).map_err(|_| ImageError::TooShort)?;
        let (directory, rest) = <[DirectoryEntry]>::ref_from_prefix_with_elems(rest, section_count)
            .map_err(|_| ImageError::TooShort)?;
        let checksum = rest.get(..CHECKSUM_LENGTH).ok_or(ImageError::TooShort)?;
        let checked_length = bytes
            .len()
            .checked_sub(rest.len())
            .ok_or(ImageError::TooShort)?;
        let checked = bytes.get(..checked_length).ok_or(ImageError::TooShort)?;
        if Sha256::digest(checked).as_slice() != checksum {
            return Err(ImageError::HeaderChecksumMismatch);
        }
        let directory_end = checked_length
            .checked_add(CHECKSUM_LENGTH)
            .ok_or(ImageError::TooShort)?
            .next_multiple_of(SECTION_ALIGNMENT);
        let sections = section_extents(directory, bytes.len(), directory_end)?;
        let automata = CheckedAutomata::over(bytes, most_automata(&sections));
        let mut image = Self {
            bytes,
            digest: checksum,
            sections_by_kind: sections_by_kind(&sections),
            sections,
            automata,
            hash_partitions: Vec::new(),
            programs: None,
            type_reaches: Vec::new(),
            type_anchor_reach: 0,
            type_magic: None,
            archive_passwords: None,
            object_kinds: None,
            kinds_within_their_matching_counts: std::array::from_fn(|_| AtomicBool::new(false)),
        };
        image.hash_partitions = image.each_hash_partition_read()?;
        image.programs = image.indexed_programs()?;
        image.object_kinds = image.checked_object_kinds()?;
        (image.type_reaches, image.type_anchor_reach) = image.checked_type_recognition()?;
        image.type_magic = image.checked_type_magic()?;
        image.archive_passwords = image.checked_archive_passwords()?;
        Ok(image)
    }

    #[must_use]
    pub fn type_reorder_reach(&self, matched_as: ObjectKind) -> u64 {
        self.type_reaches
            .iter()
            .filter(|reach| reach.required.is_none_or(|required| required == matched_as))
            .map(|reach| reach.lag)
            .max()
            .unwrap_or(0)
            .saturating_mul(2)
    }

    #[must_use]
    pub const fn type_anchor_reach(&self) -> u64 {
        self.type_anchor_reach
    }

    fn checked_type_recognition(&self) -> Result<(Vec<TypeReach>, u64), ImageError> {
        let nothing_recognised = || Ok((Vec::new(), 0));
        let Some(kinds) = self.object_kinds()? else {
            return nothing_recognised();
        };
        let Some(group) = kinds.typing_rules().recognition_group else {
            return nothing_recognised();
        };
        let Some(view) = self.pattern_group(group)? else {
            return nothing_recognised();
        };
        let malformed = |reason| ImageError::PatternGroupMalformed { group, reason };
        let mut found_with_priority: BTreeMap<u32, ObjectKind> = BTreeMap::new();
        let mut reaches: Vec<TypeReach> = Vec::new();
        let mut anchor_reach = 0;
        for index in 0..view.all_signature_count() {
            let id = PatternSignatureId(u32::try_from(index).unwrap_or(u32::MAX));
            let record = view.signature(id).map_err(malformed)?;
            let RecordedOutcome::TypeFound(finding) = record.outcome else {
                continue;
            };
            let Some(description) = kinds
                .describe(finding.found)
                .map_err(ImageError::ObjectKindsMalformed)?
            else {
                continue;
            };
            let priority = description.recognition.priority;
            match found_with_priority.insert(priority, finding.found) {
                Some(first) if first != finding.found => {
                    return Err(ImageError::RecognitionPriorityShared {
                        first,
                        second: finding.found,
                        priority,
                    });
                }
                Some(_) | None => {}
            }
            if description.offset_action.is_none() {
                continue;
            }
            anchor_reach = anchor_reach.max(completing_anchor(&view, &record).map_err(malformed)?);
            let Some(lag) = arrival_lag(&view, &record).map_err(malformed)? else {
                continue;
            };
            match reaches
                .iter_mut()
                .find(|reach| reach.required == finding.required)
            {
                Some(reach) => reach.lag = reach.lag.max(lag),
                None => reaches.push(TypeReach {
                    required: finding.required,
                    lag,
                }),
            }
        }
        Ok((reaches, anchor_reach))
    }

    fn indexed_programs(&self) -> Result<Option<ProgramIndex<'m>>, ImageError> {
        self.signature_programs()?
            .map(|programs| programs.index())
            .transpose()
            .map_err(|_| ImageError::CarriedSectionMalformed(SectionKind::SignaturePrograms))
    }

    #[must_use]
    pub fn program_index(&self) -> Option<&ProgramIndex<'m>> {
        self.programs.as_ref()
    }

    #[must_use]
    pub fn digest(&self) -> &'m [u8] {
        self.digest
    }

    #[must_use]
    pub fn sections(&self) -> &[SectionExtent] {
        &self.sections
    }

    pub fn databases(&self) -> Result<Vec<DatabaseRecord>, ImageError> {
        let bytes = self.section_bytes(SectionKind::Databases, 0)?;
        let entries =
            <[DatabaseEntry]>::ref_from_bytes(bytes).map_err(|_| ImageError::DatabasesMalformed)?;
        entries
            .iter()
            .map(|entry| {
                let name_length = entry
                    .name
                    .iter()
                    .position(|byte| *byte == 0)
                    .unwrap_or(entry.name.len());
                let name = entry
                    .name
                    .get(..name_length)
                    .and_then(|name| std::str::from_utf8(name).ok())
                    .ok_or(ImageError::DatabasesMalformed)?;
                let provenance = Provenance::ALL
                    .into_iter()
                    .find(|known| provenance_code(*known) == entry.provenance.get())
                    .ok_or(ImageError::DatabasesMalformed)?;
                Ok(DatabaseRecord {
                    name: name.to_owned(),
                    version: entry.version.get(),
                    declared_signature_count: entry.declared_signature_count.get(),
                    functionality_level: entry.functionality_level.get(),
                    provenance,
                    built: build_time(entry)?,
                })
            })
            .collect()
    }

    pub fn newest_signed_database_build_time(
        &self,
    ) -> Result<Option<SecondsSinceTheEpoch>, ImageError> {
        Ok(self
            .databases()?
            .into_iter()
            .filter(|database| database.provenance.is_signed())
            .filter_map(|database| database.built)
            .max())
    }

    #[must_use]
    pub fn hash_partition(&self, key: PartitionKey) -> Option<HashPartition<'m>> {
        self.hash_partitions(key.purpose)
            .find(|held| held.key == key)
            .map(|held| held.table)
    }

    pub fn hash_partitions(
        &self,
        purpose: HashPurpose,
    ) -> impl Iterator<Item = &HeldHashPartition<'m>> {
        self.hash_partitions
            .iter()
            .filter(move |held| held.key.purpose == purpose)
    }

    fn each_hash_partition_read(&self) -> Result<Vec<HeldHashPartition<'m>>, ImageError> {
        let mut held = Vec::new();
        for purpose in HashPurpose::ALL {
            for key in PartitionKey::all_with(purpose) {
                if let Some(table) = self.hash_partition_read(key)? {
                    held.push(HeldHashPartition { key, table });
                }
            }
        }
        Ok(held)
    }

    fn hash_partition_read(
        &self,
        key: PartitionKey,
    ) -> Result<Option<HashPartition<'m>>, ImageError> {
        let qualifier = key.qualifier();
        let Some(sizes) = self.optional_section_bytes(SectionKind::HashSizes, qualifier) else {
            return Ok(None);
        };
        let filter = self.section_bytes(SectionKind::HashFilter, qualifier)?;
        let entries = self.section_bytes(SectionKind::HashEntries, qualifier)?;
        HashPartition::read(key.algorithm, sizes, filter, entries)
            .map(Some)
            .map_err(|reason| ImageError::HashPartitionMalformed { key, reason })
    }

    pub fn pattern_group(
        &self,
        group: SignatureGroup,
    ) -> Result<Option<PatternGroup<'m>>, ImageError> {
        self.optional_section_bytes(SectionKind::PatternGroup, group.0)
            .map(PatternGroup::read)
            .transpose()
            .map_err(|reason| ImageError::PatternGroupMalformed { group, reason })
    }

    pub fn logical_group(
        &self,
        group: SignatureGroup,
    ) -> Result<Option<LogicalGroup<'m>>, ImageError> {
        self.optional_section_bytes(SectionKind::LogicalGroup, group.0)
            .map(LogicalGroup::read)
            .transpose()
            .map_err(|reason| ImageError::LogicalGroupMalformed { group, reason })
    }

    pub fn macro_subsignatures(
        &self,
        group: SignatureGroup,
    ) -> Result<Option<MacroSubsignatures<'m>>, ImageError> {
        self.optional_section_bytes(SectionKind::MacroSubsignatures, group.0)
            .map(MacroSubsignatures::read)
            .transpose()
            .map_err(|reason| ImageError::MacrosMalformed { group, reason })
    }

    pub fn validated_automaton(
        &self,
        bytes: &'m [u8],
    ) -> Result<InPlaceAutomaton<'m>, AutomatonMalformed> {
        self.automata
            .automaton(bytes)
            .map_err(|_| AutomatonMalformed)
    }

    pub fn plug_in_subsignatures(
        &self,
        group: SignatureGroup,
    ) -> Result<Option<PlugInSubsignatures<'m>>, ImageError> {
        self.optional_section_bytes(SectionKind::PlugInSubsignatures, group.0)
            .map(PlugInSubsignatures::read)
            .transpose()
            .map_err(|reason| ImageError::PlugInsMalformed { group, reason })
    }

    pub fn container_signatures(&self) -> Result<Option<ContainerSignatures<'m>>, ImageError> {
        self.optional_section_bytes(SectionKind::ContainerSignatures, 0)
            .map(ContainerSignatures::read)
            .transpose()
            .map_err(|_| ImageError::ContainerSignaturesMalformed)
    }

    pub fn engine_features(&self) -> Result<Option<EngineFeatures>, ImageError> {
        let kind = SectionKind::EngineFeatures;
        self.optional_section_bytes(kind, 0)
            .map(EngineFeatures::read)
            .transpose()
            .map_err(|_| ImageError::CarriedSectionMalformed(kind))
    }

    pub fn certificate_rules(&self) -> Result<Option<CertificateRules<'m>>, ImageError> {
        let kind = SectionKind::CertificateRules;
        self.optional_section_bytes(kind, 0)
            .map(CertificateRules::read)
            .transpose()
            .map_err(|_| ImageError::CarriedSectionMalformed(kind))
    }

    pub fn icon_groups(&self) -> Result<Option<IconGroups>, ImageError> {
        let kind = SectionKind::IconSignatures;
        self.optional_section_bytes(kind, 0)
            .map(icon_signatures::read)
            .transpose()
            .map_err(|_| ImageError::CarriedSectionMalformed(kind))
    }

    pub fn top_level_domains(&self) -> Result<Option<TopLevelDomains<'m>>, ImageError> {
        let kind = SectionKind::TopLevelDomains;
        self.optional_section_bytes(kind, 0)
            .map(TopLevelDomains::read)
            .transpose()
            .map_err(|_| ImageError::CarriedSectionMalformed(kind))
    }

    pub fn monitors_addresses(&self) -> Result<bool, ImageError> {
        Ok(self
            .url_rules()?
            .is_some_and(|rules| rules.monitor_an_address()))
    }

    pub fn url_rules(&self) -> Result<Option<UrlRules<'m>>, ImageError> {
        let kind = SectionKind::UrlRules;
        self.optional_section_bytes(kind, 0)
            .map(UrlRules::read)
            .transpose()
            .map_err(|_| ImageError::CarriedSectionMalformed(kind))
    }

    pub fn signature_programs(&self) -> Result<Option<SignaturePrograms<'m>>, ImageError> {
        let kind = SectionKind::SignaturePrograms;
        self.optional_section_bytes(kind, 0)
            .map(SignaturePrograms::read)
            .transpose()
            .map_err(|_| ImageError::CarriedSectionMalformed(kind))
    }

    pub fn signatures_left_out(&self) -> Result<Vec<SignaturesLeftOut>, ImageError> {
        let kind = SectionKind::SignaturesLeftOut;
        self.optional_section_bytes(kind, 0)
            .map_or_else(|| Ok(Vec::new()), signatures_left_out::read)
            .map_err(|_| ImageError::CarriedSectionMalformed(kind))
    }

    pub fn switched_off(&self) -> Result<Vec<SwitchedOffByALine>, ImageError> {
        let kind = SectionKind::SwitchedOff;
        self.optional_section_bytes(kind, 0)
            .map_or_else(|| Ok(Vec::new()), switched_off::read)
            .map_err(|_| ImageError::CarriedSectionMalformed(kind))
    }

    pub fn holds_a_signature(&self) -> Result<bool, ImageError> {
        let found = self.each_signature(&mut |_| ControlFlow::Break(()))?;
        Ok(found.is_break())
    }

    pub fn needed_by_every_signature(&self) -> Result<BTreeSet<DetectsOnlyWith>, ImageError> {
        let mut needed = BTreeSet::new();
        let found = self.each_signature(&mut |needs| match needs {
            Some(needs) => {
                needed.insert(needs);
                ControlFlow::Continue(())
            }
            None => ControlFlow::Break(()),
        })?;
        Ok(match found {
            ControlFlow::Continue(()) => needed,
            ControlFlow::Break(()) => BTreeSet::new(),
        })
    }

    fn each_signature(
        &self,
        visit: &mut SignatureVisitor<'_>,
    ) -> Result<ControlFlow<()>, ImageError> {
        let ended = self.each_listed_detection(visit)?.is_break()
            || self.each_partition_detecting(visit)?.is_break()
            || self.each_blocked_certificate(visit)?.is_break()
            || self.each_program_that_may_report(visit)?.is_break();
        Ok(if ended {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        })
    }

    fn each_listed_detection(
        &self,
        visit: &mut SignatureVisitor<'_>,
    ) -> Result<ControlFlow<()>, ImageError> {
        for section in &self.sections {
            let group = SignatureGroup(section.qualifier);
            let found = match section.kind {
                SectionKind::PatternGroup => match self.pattern_group(group)? {
                    Some(patterns) => patterns
                        .each_detection(|category| visit(needed_by(category)))
                        .map_err(|reason| ImageError::PatternGroupMalformed { group, reason })?,
                    None => ControlFlow::Continue(()),
                },
                SectionKind::LogicalGroup => match self.logical_group(group)? {
                    Some(logical) => logical
                        .each_detection(|category| visit(needed_by(category)))
                        .map_err(|reason| ImageError::LogicalGroupMalformed { group, reason })?,
                    None => ControlFlow::Continue(()),
                },
                SectionKind::ContainerSignatures if section.item_count > 0 => visit(None),
                SectionKind::UrlRules if self.monitors_addresses()? => visit(None),
                SectionKind::ContainerSignatures
                | SectionKind::UrlRules
                | SectionKind::Databases
                | SectionKind::HashSizes
                | SectionKind::HashFilter
                | SectionKind::HashEntries
                | SectionKind::Names
                | SectionKind::ObjectKinds
                | SectionKind::TypeMagic
                | SectionKind::UnwantedCategories
                | SectionKind::SelectionFilters
                | SectionKind::PlugInSubsignatures
                | SectionKind::EngineFeatures
                | SectionKind::CertificateRules
                | SectionKind::IconSignatures
                | SectionKind::SignaturePrograms
                | SectionKind::EngineAlerts
                | SectionKind::SignaturesLeftOut
                | SectionKind::SwitchedOff
                | SectionKind::TopLevelDomains
                | SectionKind::ArchivePasswords
                | SectionKind::MacroSubsignatures => ControlFlow::Continue(()),
            };
            if found.is_break() {
                return Ok(found);
            }
        }
        Ok(ControlFlow::Continue(()))
    }

    fn each_partition_detecting(
        &self,
        visit: &mut SignatureVisitor<'_>,
    ) -> Result<ControlFlow<()>, ImageError> {
        for purpose in [
            HashPurpose::ExecutableSectionDetection,
            HashPurpose::ExecutableImportDetection,
            HashPurpose::WholeObjectDetection,
        ] {
            for key in PartitionKey::all_with(purpose) {
                if self.holds_a_hash_no_other_cancels(key)?
                    && visit(needed_by(key.category)).is_break()
                {
                    return Ok(ControlFlow::Break(()));
                }
            }
        }
        Ok(ControlFlow::Continue(()))
    }

    fn holds_a_hash_no_other_cancels(&self, key: PartitionKey) -> Result<bool, ImageError> {
        let malformed = |reason| ImageError::HashPartitionMalformed { key, reason };
        let Some(partition) = self.hash_partition(key) else {
            return Ok(false);
        };
        let trusted = match key.purpose {
            HashPurpose::WholeObjectDetection => self.hash_partition(PartitionKey {
                purpose: HashPurpose::WholeObjectTrust,
                category: Category::Malware,
                ..key
            }),
            HashPurpose::ExecutableSectionDetection
            | HashPurpose::ExecutableImportDetection
            | HashPurpose::WholeObjectTrust => None,
        };
        for entry in partition.entries() {
            let (size, digest) = entry.map_err(malformed)?;
            let cancelled = match &trusted {
                Some(trusted) => trusted.holds(size, digest).map_err(malformed)?,
                None => false,
            };
            if !cancelled {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn each_blocked_certificate(
        &self,
        visit: &mut SignatureVisitor<'_>,
    ) -> Result<ControlFlow<()>, ImageError> {
        let malformed = |_| ImageError::CarriedSectionMalformed(SectionKind::CertificateRules);
        let Some(rules) = self.certificate_rules()? else {
            return Ok(ControlFlow::Continue(()));
        };
        for rule in rules.rules() {
            if rule.map_err(malformed)?.trust == CertificateTrust::Blocked && visit(None).is_break()
            {
                return Ok(ControlFlow::Break(()));
            }
        }
        Ok(ControlFlow::Continue(()))
    }

    fn each_program_that_may_report(
        &self,
        visit: &mut SignatureVisitor<'_>,
    ) -> Result<ControlFlow<()>, ImageError> {
        let malformed = |_| ImageError::CarriedSectionMalformed(SectionKind::SignaturePrograms);
        let Some(programs) = self.signature_programs()? else {
            return Ok(ControlFlow::Continue(()));
        };
        for program in programs.programs() {
            let program = program.map_err(malformed)?;
            let needs =
                (!program.from_signed_container).then_some(DetectsOnlyWith::UnsignedPrograms);
            if program.body.is_some() && !program.proven_inert && visit(needs).is_break() {
                return Ok(ControlFlow::Break(()));
            }
        }
        Ok(ControlFlow::Continue(()))
    }

    pub const fn object_kinds(&self) -> Result<Option<ObjectKinds<'m>>, ImageError> {
        Ok(self.object_kinds)
    }

    fn checked_object_kinds(&self) -> Result<Option<ObjectKinds<'m>>, ImageError> {
        self.optional_section_bytes(SectionKind::ObjectKinds, 0)
            .map(ObjectKinds::read)
            .transpose()
            .map_err(ImageError::ObjectKindsMalformed)
    }

    #[must_use]
    #[inline]
    pub fn matching_counts_checked(&self, kind: ObjectKind, selection: SelectionShape) -> bool {
        self.matching_counts_record(kind, selection)
            .is_some_and(|checked| checked.load(Ordering::Acquire))
    }

    pub fn record_matching_counts_checked(&self, kind: ObjectKind, selection: SelectionShape) {
        if let Some(checked) = self.matching_counts_record(kind, selection) {
            checked.store(true, Ordering::Release);
        }
    }

    fn matching_counts_record(
        &self,
        kind: ObjectKind,
        selection: SelectionShape,
    ) -> Option<&AtomicBool> {
        ObjectKind::ALL
            .binary_search(&kind)
            .ok()?
            .checked_mul(SelectionShape::ALL.len())
            .and_then(|first| first.checked_add(selection.index()))
            .and_then(|index| self.kinds_within_their_matching_counts.get(index))
    }

    #[must_use]
    pub const fn archive_passwords(&self) -> Option<ArchivePasswords<'m>> {
        self.archive_passwords
    }

    fn checked_archive_passwords(&self) -> Result<Option<ArchivePasswords<'m>>, ImageError> {
        let kind = SectionKind::ArchivePasswords;
        self.optional_section_bytes(kind, 0)
            .map(ArchivePasswords::read)
            .transpose()
            .map_err(|_| ImageError::CarriedSectionMalformed(kind))
    }

    pub const fn type_magic(&self) -> Result<Option<TypeMagic<'m>>, ImageError> {
        Ok(self.type_magic)
    }

    fn checked_type_magic(&self) -> Result<Option<TypeMagic<'m>>, ImageError> {
        let Some(magic) = self
            .optional_section_bytes(SectionKind::TypeMagic, 0)
            .map(TypeMagic::read)
            .transpose()
            .map_err(ImageError::TypeMagicMalformed)?
        else {
            return Ok(None);
        };
        magic
            .check_every_rule()
            .map_err(ImageError::TypeMagicMalformed)?;
        Ok(Some(magic))
    }

    pub fn selection_filter(
        &self,
        groups: &[SignatureGroup],
    ) -> Result<Option<SelectionFilter<'m>>, ImageError> {
        let Some(bytes) = self.optional_section_bytes(SectionKind::SelectionFilters, 0) else {
            return Ok(None);
        };
        selection_filters::find(bytes, groups).map_err(ImageError::SelectionFiltersMalformed)
    }

    pub fn unwanted_category(
        &self,
        name: NameId,
    ) -> Result<Option<UnwantedCategory<'m>>, ImageError> {
        let Some(bytes) = self.optional_section_bytes(SectionKind::UnwantedCategories, 0) else {
            return Ok(None);
        };
        UnwantedCategories::read(bytes)
            .and_then(|categories| categories.of(name))
            .map_err(ImageError::UnwantedCategoriesMalformed)
    }

    pub fn engine_alert_name(
        &self,
        alert: EngineAlert,
    ) -> Result<Option<SignatureName>, ImageError> {
        let kind = SectionKind::EngineAlerts;
        let Some(bytes) = self.optional_section_bytes(kind, 0) else {
            return Ok(None);
        };
        let alerts =
            EngineAlerts::read(bytes).map_err(|_| ImageError::CarriedSectionMalformed(kind))?;
        alerts
            .name_of(alert)
            .map(|name| self.signature_name(name))
            .transpose()
    }

    pub fn signature_name(&self, id: NameId) -> Result<SignatureName, ImageError> {
        let names = NamesView::read(self.section_bytes(SectionKind::Names, 0)?)
            .map_err(ImageError::NamesMalformed)?;
        names.signature_name(id).map_err(ImageError::NamesMalformed)
    }

    pub fn signature_indicator(&self, id: NameId) -> Result<Indicator, ImageError> {
        let names = NamesView::read(self.section_bytes(SectionKind::Names, 0)?)
            .map_err(ImageError::NamesMalformed)?;
        names.indicator(id).map_err(ImageError::NamesMalformed)
    }

    pub fn verify_sections(&self) -> Result<(), ImageError> {
        let (_, rest) = Header::ref_from_prefix(self.bytes).map_err(|_| ImageError::TooShort)?;
        let (directory, _) =
            <[DirectoryEntry]>::ref_from_prefix_with_elems(rest, self.sections.len())
                .map_err(|_| ImageError::TooShort)?;
        for (extent, entry) in self.sections.iter().zip(directory) {
            let bytes = self
                .bytes
                .get(extent.range.clone())
                .ok_or(ImageError::TooShort)?;
            if Sha256::digest(bytes).as_slice() != entry.checksum {
                return Err(ImageError::SectionChecksumMismatch {
                    kind: extent.kind,
                    qualifier: extent.qualifier,
                });
            }
        }
        Ok(())
    }

    fn optional_section_bytes(&self, kind: SectionKind, qualifier: u32) -> Option<&'m [u8]> {
        let first = self
            .sections_by_kind
            .partition_point(|section| (section.kind, section.qualifier) < (kind, qualifier));
        let section = self
            .sections_by_kind
            .get(first)
            .filter(|section| section.kind == kind && section.qualifier == qualifier)?;
        self.bytes.get(section.range.clone())
    }

    fn section_bytes(&self, kind: SectionKind, qualifier: u32) -> Result<&'m [u8], ImageError> {
        self.optional_section_bytes(kind, qualifier)
            .ok_or(ImageError::SectionMissing { kind, qualifier })
    }
}

fn build_time(entry: &DatabaseEntry) -> Result<Option<SecondsSinceTheEpoch>, ImageError> {
    match entry.built_recorded.get() {
        0 => Ok(None),
        1 => Ok(Some(SecondsSinceTheEpoch(entry.built.get()))),
        _ => Err(ImageError::DatabasesMalformed),
    }
}

const AUTOMATA_PER_EXPRESSION: u64 = 2;
const AUTOMATA_PER_ENTRY_NAME: u64 = 1;

fn most_automata(sections: &[SectionExtent]) -> usize {
    sections
        .iter()
        .filter_map(|section| {
            let automata_per_item = match section.kind {
                SectionKind::PlugInSubsignatures | SectionKind::UrlRules => AUTOMATA_PER_EXPRESSION,
                SectionKind::ContainerSignatures => AUTOMATA_PER_ENTRY_NAME,
                _ => return None,
            };
            Some((section, automata_per_item))
        })
        .map(|(section, automata_per_item)| {
            let by_count = section.item_count.saturating_mul(automata_per_item);
            let by_room = section.range.len().div_ceil(AUTOMATON_ALIGNMENT);
            usize::try_from(by_count).unwrap_or(usize::MAX).min(by_room)
        })
        .fold(0, usize::saturating_add)
}

fn section_extents(
    directory: &[DirectoryEntry],
    image_length: usize,
    directory_end: usize,
) -> Result<Vec<SectionExtent>, ImageError> {
    let mut earliest_start = directory_end;
    let mut extents = Vec::with_capacity(directory.len());
    for (index, entry) in directory.iter().enumerate() {
        let kind = SectionKind::from_code(entry.kind.get()).ok_or(ImageError::UnknownSection {
            index,
            kind: entry.kind.get(),
        })?;
        let start = usize::try_from(entry.offset.get())
            .map_err(|_| ImageError::SectionOutsideTheImage { index })?;
        let length = usize::try_from(entry.length.get())
            .map_err(|_| ImageError::SectionOutsideTheImage { index })?;
        let end = start
            .checked_add(length)
            .filter(|end| *end <= image_length)
            .ok_or(ImageError::SectionOutsideTheImage { index })?;
        if start < earliest_start || start % SECTION_ALIGNMENT != 0 {
            return Err(ImageError::SectionMisplaced { index });
        }
        earliest_start = end;
        extents.push(SectionExtent {
            kind,
            qualifier: entry.qualifier.get(),
            range: start..end,
            item_count: entry.item_count.get(),
        });
    }
    Ok(extents)
}

fn completing_anchor(
    view: &PatternGroup<'_>,
    record: &PatternSignatureRecord,
) -> Result<u64, GroupMalformed> {
    let last_segment = record.segment_count.saturating_sub(1);
    let program = ProgramId(record.first_program.0.saturating_add(last_segment));
    let header = view.program_header(program)?;
    Ok(u64::from(header.anchor().displacement.farthest))
}

fn arrival_lag(
    view: &PatternGroup<'_>,
    record: &PatternSignatureRecord,
) -> Result<Option<u64>, GroupMalformed> {
    let window = match record.placement {
        Placement::Anywhere => 0,
        Placement::FromStart { shift, .. } => u64::from(shift),
        Placement::BeforeEnd { distance, shift } => {
            u64::from(distance).saturating_add(u64::from(shift))
        }
        Placement::InExecutable { .. } => return Ok(None),
    };
    let mut span = window;
    for segment in 0..record.segment_count {
        let program = ProgramId(record.first_program.0.saturating_add(segment));
        let header = view.program_header(program)?;
        span = span.saturating_add(u64::from(header.longest.get()));
        if segment.saturating_add(1) < record.segment_count {
            if header.successor_gap_unbounded() {
                return Ok(None);
            }
            let successor = view.program_header(ProgramId(program.0.saturating_add(1)))?;
            span = span.saturating_add(u64::from(successor.gap_most.get()));
        }
    }
    Ok(Some(span))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectionShape {
    OwnGroups,
    WithTypeRecognition,
    WithRecognitionBeyondTheReference,
    TypeRecognitionOnly,
}

impl SelectionShape {
    pub const ALL: [Self; 4] = [
        Self::OwnGroups,
        Self::WithTypeRecognition,
        Self::WithRecognitionBeyondTheReference,
        Self::TypeRecognitionOnly,
    ];

    const fn index(self) -> usize {
        match self {
            Self::OwnGroups => 0,
            Self::WithTypeRecognition => 1,
            Self::WithRecognitionBeyondTheReference => 2,
            Self::TypeRecognitionOnly => 3,
        }
    }
}
