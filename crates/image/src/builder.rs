use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use sha2::{Digest as _, Sha256};
use zerocopy::IntoBytes;
use zerocopy::little_endian::{I64, U32, U64};

use crate::anchor_steering::steer_long_anchors_off_runs;
use crate::byte_rarity::{MatchedContent, rarity_of};
use crate::certificate_rules::{self, CertificateRule};
use crate::container_signatures::{self, ContainerSignaturesNotBuilt, PendingContainerSignature};
use crate::engine_alerts::{self, EngineAlert};
use crate::engine_features::{self, EngineFeature};
use crate::hash_partition::{self, PartitionKey, PartitionNotBuilt, PendingEntry};
use crate::icon_signatures::{self, IconGroups};
use crate::layout::{
    BYTE_ORDER_MARK, CHECKSUM_LENGTH, DATABASE_NAME_LENGTH, DatabaseEntry, DirectoryEntry, Header,
    LAYOUT_VERSION, MAGIC, SECTION_ALIGNMENT, SectionKind,
};
use crate::logical_expression::{
    ExpressionNotCompiled, count_ceilings, gate_of, holds_with_no_matches, postfix_steps,
};
use crate::logical_group::{
    self, LogicalGroup, LogicalGroupNotBuilt, LogicalSignatureId, MatchingPass,
    PendingLogicalSignature, PendingSubsignature, place_bytes_of_the_forms,
};
use crate::macro_subsignatures::{
    self, BodyNotSeen, MacroBodyId, MacroSubsignatures, NewBody, PendingBodyId, PendingMacros,
};
use crate::matching_counts::MatchingCounts;
use crate::model::SignatureProgramId;
use crate::model::{
    Category, ContainerSignature, DatabaseRecord, Digest, Expression, HashSignature, HashedSize,
    Indicator, LogicalConditions, LogicalOutcome, LogicalSignature, PartMemory, PatternOutcome,
    PatternSignature, Placement, Provenance, ReportWindows, SignatureGroup, Subsignature,
    TypeFinding, UnwantedCategory,
};
use crate::names::{self, NameId};
use crate::object_kind::ObjectKind;
use crate::object_kinds::{
    self, FoundBy, KindDescription, KindsNotBuilt, TextNormalisation, TypingRules,
};
use crate::pattern_group::{
    self, GroupNotBuilt, PatternGroup, PatternSignatureId, PendingPatternSignature, RecordedOutcome,
};
use crate::pattern_program::{
    Anchor, LONG_ANCHOR_LENGTH, PatternNotCompiled, Segment, segments_of,
};
use crate::plug_in_subsignatures::{
    self, PendingComparison, PendingExpression, PendingImageHash, PendingPlugIns, PlugInsNotBuilt,
};
use crate::selection_filters::{self, GroupAnchors};
use crate::signature_programs::{self, ProgramRules, ProgramsNotBuilt, SignatureProgram};
use crate::signatures_left_out::{self, SignaturesLeftOut};
use crate::switched_off::{self, SwitchedOffByALine};
use crate::top_level_domains::{self, TopLevelDomain};
use crate::type_magic::{self, MagicTable, PendingMagic};
use crate::unwanted_categories;
use crate::url_rules::{self, UrlRule, UrlRulesNotBuilt};

#[derive(Debug, PartialEq, Eq)]
pub enum BuildError {
    DatabaseNameTooLong {
        name: String,
    },
    NameWithTwoIndicators {
        name: String,
    },
    TooManySignatures,
    TooManyForms(String),
    HashPartition {
        key: PartitionKey,
        reason: String,
    },
    Pattern {
        name: String,
        reason: PatternNotCompiled,
    },
    PatternGroup {
        group: SignatureGroup,
        reason: GroupNotBuilt,
    },
    Expression {
        name: String,
        reason: ExpressionNotCompiled,
    },
    LogicalGroup {
        group: SignatureGroup,
        reason: LogicalGroupNotBuilt,
    },
    PlugIns {
        group: SignatureGroup,
        reason: PlugInsNotBuilt,
    },
    ContainerSignatures(ContainerSignaturesNotBuilt),
    CarriedSection(SectionKind),
    ProgramRulesMissing,
    SignaturePrograms(ProgramsNotBuilt),
    UrlRules(UrlRulesNotBuilt),
    ObjectKinds(KindsNotBuilt),
    TypeMagicTooLarge,
    SignaturesLeftOutTooLarge,
    UnwantedCategories,
    SelectionFilters,
    GroupUnreadAfterBuilding(SignatureGroup),
    Names,
    TooManySections,
    RecognitionPriorityShared {
        first: ObjectKind,
        second: ObjectKind,
        priority: u32,
    },
    TypeFoundOutsideRecognition {
        group: SignatureGroup,
    },
}

impl fmt::Display for BuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DatabaseNameTooLong { name } => write!(
                formatter,
                "the database name {name:?} is longer than the image's {DATABASE_NAME_LENGTH} bytes"
            ),
            Self::NameWithTwoIndicators { name } => write!(
                formatter,
                "the signature name {name:?} is given two different kinds of indicator"
            ),
            Self::TooManySignatures => write!(
                formatter,
                "more signatures than an image can number with 32 bits"
            ),
            Self::TooManyForms(name) => write!(formatter, "{name:?} has a body of too many forms"),
            Self::HashPartition { key, reason } => {
                write!(formatter, "cannot build the hash table {key:?}: {reason}")
            }
            Self::Pattern { name, reason } => {
                write!(
                    formatter,
                    "cannot compile the pattern of {name:?}: {reason:?}"
                )
            }
            Self::PatternGroup { group, reason } => write!(
                formatter,
                "cannot build the pattern signatures of group {}: {reason:?}",
                group.0
            ),
            Self::Expression { name, reason } => write!(
                formatter,
                "cannot compile the logical expression of {name:?}: {reason:?}"
            ),
            Self::LogicalGroup { group, reason } => write!(
                formatter,
                "cannot build the logical signatures of group {}: {reason:?}",
                group.0
            ),
            Self::PlugIns { group, reason } => write!(
                formatter,
                "cannot build the regular expressions, byte comparisons and image hashes of group {}: {reason:?}",
                group.0
            ),
            Self::CarriedSection(kind) => write!(formatter, "the {kind:?} section is too large"),
            Self::SignaturePrograms(reason) => {
                write!(formatter, "cannot build the signature programs: {reason:?}")
            }
            Self::ProgramRulesMissing => write!(
                formatter,
                "signature programs were added without the rules their form is read by"
            ),
            Self::UrlRules(reason) => write!(formatter, "cannot build the URL rules: {reason:?}"),
            Self::ContainerSignatures(reason) => {
                write!(
                    formatter,
                    "cannot build the container signatures: {reason:?}"
                )
            }
            Self::ObjectKinds(reason) => {
                write!(formatter, "cannot build the object kinds: {reason:?}")
            }
            Self::SignaturesLeftOutTooLarge => write!(
                formatter,
                "the record of the signatures left out is larger than the image can hold"
            ),
            Self::TypeMagicTooLarge => {
                write!(
                    formatter,
                    "the type magic is larger than the image can hold"
                )
            }
            Self::UnwantedCategories => write!(
                formatter,
                "cannot build the categories of potentially unwanted signatures"
            ),
            Self::SelectionFilters => {
                write!(formatter, "cannot build the filters of the selected groups")
            }
            Self::GroupUnreadAfterBuilding(group) => write!(
                formatter,
                "signature group {} cannot be read back after it was built",
                group.0
            ),
            Self::Names => write!(formatter, "cannot build the names section"),
            Self::TooManySections => write!(formatter, "more sections than an image can number"),
            Self::TypeFoundOutsideRecognition { group } => write!(
                formatter,
                "group {} holds a type signature that only a type recognition group may hold",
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
        }
    }
}

impl std::error::Error for BuildError {}

struct PendingHash {
    id: HashEntryId,
    size: HashedSize,
    digest: Digest,
    name: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HashEntryId(pub u32);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashBucket {
    pub key: PartitionKey,
    pub size: HashedSize,
    pub entries_in_load_order: Vec<(HashEntryId, Digest)>,
    pub looked_up_beside: BTreeSet<HashEntryId>,
}

#[derive(Default)]
pub struct ImageBuilder {
    databases: Vec<DatabaseRecord>,
    name_text: String,
    name_spans: Vec<NameSpan>,
    partitions: BTreeMap<PartitionKey, Vec<PendingHash>>,
    hash_count: u32,
    withdrawn_hashes: BTreeSet<HashEntryId>,
    groups: BTreeMap<SignatureGroup, PendingGroup>,
    kinds: BTreeMap<ObjectKind, KindDescription>,
    typing: Option<TypingRules>,
    text_normalisation: Option<TextNormalisation>,
    magic: Vec<PendingMagic>,
    unwanted_categories: BTreeMap<String, Option<String>>,
    containers: Vec<PendingContainer>,
    engine_features: Option<Vec<EngineFeature>>,
    engine_alerts: Vec<(EngineAlert, u32)>,
    certificate_rules: Vec<CertificateRule>,
    icon_groups: Option<IconGroups>,
    url_rules: Vec<UrlRule>,
    top_level_domains: Vec<Section>,
    programs: Vec<SignatureProgram>,
    program_rules: Option<ProgramRules>,
    normalised_text_groups: BTreeSet<SignatureGroup>,
    parts_seen_beside: BTreeMap<SignatureGroup, SignatureGroup>,
    signatures_left_out: Vec<SignaturesLeftOut>,
    switched_off: Vec<SwitchedOffByALine>,
}

struct PendingContainer {
    name: u32,
    signature: PendingContainerSignature,
}

struct PendingGroup {
    patterns: Vec<PendingPattern>,
    logical: Vec<PendingLogical>,
    macros: PendingMacros,
    plug_ins: PendingPlugIns,
    report_windows: Option<ReportWindows>,
    part_memory: PartMemory,
}

impl Default for PendingGroup {
    fn default() -> Self {
        Self {
            patterns: Vec::new(),
            logical: Vec::new(),
            macros: PendingMacros::default(),
            plug_ins: PendingPlugIns::default(),
            report_windows: None,
            part_memory: PartMemory::EarliestEnd,
        }
    }
}

impl PendingGroup {
    fn seek(&mut self, bodies: Vec<NewBody>) {
        self.patterns
            .extend(bodies.into_iter().map(|body| PendingPattern {
                outcome: PendingOutcome::SeenByMacros(body.id),
                category: body.category,
                placement: body.placement,
                report_rank: 0,
                pass: MatchingPass::Main,
                segments: vec![body.segment],
            }));
    }

    fn seek_before_a_macro(
        &mut self,
        subsignature: (LogicalSignatureId, u16),
        (category, placement): (Category, Placement),
        patterns: Vec<Vec<Segment>>,
    ) -> Result<(), BodyNotSeen> {
        for segments in patterns {
            let bodies =
                self.macros
                    .body_before_a_macro(subsignature, (category, placement), segments)?;
            self.seek(bodies);
        }
        Ok(())
    }

    fn meet_every_part_in_the_main_pass(&mut self) {
        for pattern in &mut self.patterns {
            if pattern.segments.len() <= 1 {
                continue;
            }
            pattern.pass = MatchingPass::Main;
            let PendingOutcome::Subsignature { logical, index } = pattern.outcome else {
                continue;
            };
            if let Some(subsignature) = usize::try_from(logical.0)
                .ok()
                .and_then(|logical| self.logical.get_mut(logical))
                .and_then(|logical| logical.subsignatures.get_mut(usize::from(index)))
            {
                subsignature.pass = MatchingPass::Main;
            }
        }
    }

    fn seek_parts_found_only_behind_the_one_before(
        &mut self,
        furthest: u32,
    ) -> Result<(), std::num::TryFromIntError> {
        let mut sought = Vec::new();
        for (id, pattern) in self.patterns.iter().enumerate() {
            let id = PatternSignatureId(u32::try_from(id)?);
            let before_the_furthest = usize::try_from(furthest.saturating_sub(1))?;
            for (index, segment) in pattern
                .segments
                .iter()
                .enumerate()
                .take(before_the_furthest)
            {
                if !segment.is_armed_by_predecessor(u32::try_from(index)?) {
                    continue;
                }
                sought.push(PendingPattern {
                    outcome: PendingOutcome::PartBesideMacros {
                        pattern: id,
                        segment: u16::try_from(index)?,
                    },
                    category: pattern.category,
                    placement: Placement::Anywhere,
                    report_rank: 0,
                    pass: MatchingPass::Main,
                    segments: vec![segment.clone().on_its_own()],
                });
            }
        }
        self.patterns.extend(sought);
        Ok(())
    }
}

fn placed_anywhere(subsignatures: &[Subsignature]) -> Vec<bool> {
    subsignatures
        .iter()
        .map(|subsignature| {
            matches!(subsignature, Subsignature::Content(content) if content.placement == Placement::Anywhere)
        })
        .collect()
}

fn body_not_seen(name: &str, reason: BodyNotSeen) -> BuildError {
    match reason {
        BodyNotSeen::TooMany => BuildError::TooManySignatures,
        BodyNotSeen::NotCompiled(reason) => BuildError::Pattern {
            name: name.to_owned(),
            reason,
        },
    }
}

fn a_macro_follows(signature: &LogicalSignature<'_>, index: u16) -> bool {
    let next = usize::from(index).saturating_add(1);
    matches!(
        signature.subsignatures.get(next),
        Some(Subsignature::Macro(_))
    )
}

enum PendingOutcome {
    Detection(u32),
    TypeFound(TypeFinding),
    Subsignature {
        logical: LogicalSignatureId,
        index: u16,
    },
    SeenByMacros(PendingBodyId),
    PartBesideMacros {
        pattern: PatternSignatureId,
        segment: u16,
    },
}

struct PendingPattern {
    outcome: PendingOutcome,
    category: Category,
    placement: Placement,
    report_rank: u8,
    pass: MatchingPass,
    segments: Vec<Segment>,
}

struct PendingLogical {
    name: u32,
    outcome: LogicalOutcome,
    category: Category,
    steps: Vec<crate::logical_expression::ExpressionStep>,
    subsignatures: Vec<PendingSubsignature>,
    conditions: LogicalConditions,
    holds_with_no_matches: bool,
    gated_by: Option<Expression>,
    placed_anywhere: Vec<bool>,
}

const MOST_FORMS_OF_A_BODY: usize = 2;
const HITS_SCALE_BITS: u32 = 48;
const RECORDED_STARTS_OF_A_COMPARED_SUBSIGNATURE: u32 = 1024;
const SIXTEENTHS_PER_BIT: u32 = 16;

fn expected_hits_of_anchor(
    anchor: &Anchor,
    content: MatchedContent,
    sharing_penalty: &dyn Fn(&[u8]) -> u32,
) -> u64 {
    let rarity_bits = match anchor {
        Anchor::Long { bytes, .. } => {
            rarity_of(bytes, content).saturating_sub(sharing_penalty(bytes))
        }
        Anchor::Short { bytes, .. } => rarity_of(bytes, content),
        Anchor::Everywhere => 0,
    } / SIXTEENTHS_PER_BIT;
    1u64.checked_shl(HITS_SCALE_BITS.saturating_sub(rarity_bits.min(HITS_SCALE_BITS)))
        .unwrap_or(u64::MAX)
}

fn expected_hits(
    placement: Placement,
    segments: &[Segment],
    content: MatchedContent,
    sharing_penalty: &dyn Fn(&[u8]) -> u32,
) -> u64 {
    segments
        .iter()
        .enumerate()
        .filter(|(index, _)| *index > 0 || placement == Placement::Anywhere)
        .fold(0u64, |hits, (_, segment)| {
            hits.saturating_add(expected_hits_of_anchor(
                &segment.anchor,
                content,
                sharing_penalty,
            ))
        })
}

struct NameSpan {
    start: usize,
    end: usize,
    indicator: Indicator,
}

struct Section {
    kind: SectionKind,
    qualifier: u32,
    item_count: u64,
    bytes: Vec<u8>,
}

impl ImageBuilder {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_database(&mut self, database: DatabaseRecord) -> Result<(), BuildError> {
        if database.name.len() > DATABASE_NAME_LENGTH {
            return Err(BuildError::DatabaseNameTooLong {
                name: database.name,
            });
        }
        self.databases.push(database);
        Ok(())
    }

    fn add_name(&mut self, name: &str, indicator: Indicator) -> Result<u32, BuildError> {
        let id = u32::try_from(self.name_spans.len()).map_err(|_| BuildError::TooManySignatures)?;
        let start = self.name_text.len();
        self.name_text.push_str(name);
        self.name_spans.push(NameSpan {
            start,
            end: self.name_text.len(),
            indicator,
        });
        Ok(id)
    }

    pub fn match_group_against_normalised_text(&mut self, group: SignatureGroup) {
        self.normalised_text_groups.insert(group);
    }

    pub fn see_parts_beside(&mut self, macros_of: SignatureGroup, bodies_of: SignatureGroup) {
        self.parts_seen_beside.insert(macros_of, bodies_of);
    }

    fn content_matched_by(&self, group: SignatureGroup) -> MatchedContent {
        if self.normalised_text_groups.contains(&group) {
            MatchedContent::NormalisedText
        } else {
            MatchedContent::AnyBytes
        }
    }

    pub fn add_pattern_signature(
        &mut self,
        signature: &PatternSignature<'_>,
    ) -> Result<(), BuildError> {
        let content = self.content_matched_by(signature.group);
        let segments =
            segments_of(signature.pattern, content).map_err(|reason| BuildError::Pattern {
                name: match signature.outcome {
                    PatternOutcome::Detection { name, .. } => name.to_owned(),
                    PatternOutcome::TypeFound(finding) => format!("{finding:?}"),
                    PatternOutcome::SeenByMacros(group) => format!("{group:?}"),
                },
                reason,
            })?;
        let outcome = match signature.outcome {
            PatternOutcome::Detection { name, indicator } => {
                PendingOutcome::Detection(self.add_name(name, indicator)?)
            }
            PatternOutcome::TypeFound(finding) => PendingOutcome::TypeFound(finding),
            PatternOutcome::SeenByMacros(group) => {
                self.groups
                    .entry(signature.group)
                    .or_default()
                    .macros
                    .body_of_a_group(group, signature.category, segments);
                return Ok(());
            }
        };
        self.groups
            .entry(signature.group)
            .or_default()
            .patterns
            .push(PendingPattern {
                outcome,
                category: signature.category,
                placement: signature.placement,
                report_rank: signature.report_rank,
                pass: MatchingPass::Main,
                segments,
            });
        Ok(())
    }

    pub fn add_logical_signature(
        &mut self,
        signature: &LogicalSignature<'_>,
    ) -> Result<(), BuildError> {
        let described = || signature.name.to_owned();
        let subsignature_count = signature.subsignatures.len();
        let steps = postfix_steps(signature.expression, subsignature_count).map_err(|reason| {
            BuildError::Expression {
                name: described(),
                reason,
            }
        })?;
        let content = self.content_matched_by(signature.group);
        let segmented = segmented_contents(signature, content)?;
        let has_plug_ins = segmented.iter().any(Option::is_none);
        let hits = expected_hits_of_subsignatures(signature.subsignatures, &segmented, content);
        let holds_without_matches = holds_with_no_matches(&steps);
        let gate = if holds_without_matches || has_plug_ins {
            None
        } else {
            gate_of(signature.expression, &|index| {
                hits.get(usize::from(index)).copied().unwrap_or(u64::MAX)
            })
        };
        let ceilings = plug_in_aware_ceilings(signature.expression, signature.subsignatures);
        let name = self.add_name(signature.name, signature.indicator)?;
        let group = self.groups.entry(signature.group).or_default();
        let logical = LogicalSignatureId(
            u32::try_from(group.logical.len()).map_err(|_| BuildError::TooManySignatures)?,
        );
        group
            .macros
            .record(logical, signature.subsignatures)
            .map_err(|_| BuildError::TooManySignatures)?;
        let mut subsignatures = Vec::with_capacity(subsignature_count);
        for (index, (subsignature, patterns)) in
            signature.subsignatures.iter().zip(segmented).enumerate()
        {
            let index = u16::try_from(index).map_err(|_| BuildError::TooManySignatures)?;
            let ceiling = ceilings.get(usize::from(index)).copied().unwrap_or(1);
            let (Subsignature::Content(content), Some(patterns)) = (subsignature, patterns) else {
                add_plug_in(
                    &mut group.plug_ins,
                    logical,
                    index,
                    subsignature,
                    subsignature_count,
                );
                subsignatures.push(PendingSubsignature::without_a_pattern(ceiling));
                continue;
            };
            if a_macro_follows(signature, index) {
                group
                    .seek_before_a_macro(
                        (logical, index),
                        (signature.category, content.placement),
                        patterns,
                    )
                    .map_err(|reason| body_not_seen(signature.name, reason))?;
                subsignatures.push(PendingSubsignature::without_a_pattern(ceiling));
                continue;
            }
            let in_gate = gate.as_ref().is_none_or(|gate| gate.contains(&index));
            let pass = pass_of(in_gate, content.placement);
            let pattern = PatternSignatureId(
                u32::try_from(group.patterns.len()).map_err(|_| BuildError::TooManySignatures)?,
            );
            let pattern_count = u8::try_from(patterns.len())
                .ok()
                .filter(|forms| usize::from(*forms) <= MOST_FORMS_OF_A_BODY)
                .ok_or_else(|| BuildError::TooManyForms(signature.name.to_owned()))?;
            let place_bytes = place_bytes_of(&patterns);
            for segments in patterns {
                group.patterns.push(PendingPattern {
                    outcome: PendingOutcome::Subsignature { logical, index },
                    category: signature.category,
                    placement: content.placement,
                    report_rank: 0,
                    pass,
                    segments,
                });
            }
            subsignatures.push(PendingSubsignature {
                pattern: Some(pattern),
                pattern_count,
                ceiling,
                pass,
                place_bytes,
            });
        }
        group.logical.push(PendingLogical {
            name,
            outcome: signature.outcome,
            category: signature.category,
            steps,
            subsignatures,
            conditions: signature.conditions.clone(),
            holds_with_no_matches: holds_without_matches,
            gated_by: gate.is_some().then(|| signature.expression.clone()),
            placed_anywhere: placed_anywhere(signature.subsignatures),
        });
        Ok(())
    }

    pub fn set_engine_features(&mut self, enabled: &[EngineFeature]) {
        self.engine_features = Some(enabled.to_vec());
    }

    pub fn name_engine_alert(
        &mut self,
        alert: EngineAlert,
        name: &str,
        indicator: Indicator,
    ) -> Result<(), BuildError> {
        let name = self.add_name(name, indicator)?;
        self.engine_alerts.push((alert, name));
        Ok(())
    }

    pub fn record_switched_off(&mut self, switched_off: Vec<SwitchedOffByALine>) {
        self.switched_off = switched_off;
    }

    pub fn record_signatures_left_out(&mut self, left_out: Vec<SignaturesLeftOut>) {
        self.signatures_left_out = left_out;
    }

    pub fn add_certificate_rule(&mut self, rule: CertificateRule) {
        self.certificate_rules.push(rule);
    }

    pub fn set_icon_groups(&mut self, groups: IconGroups) {
        self.icon_groups = Some(groups);
    }

    pub fn add_url_rule(&mut self, rule: UrlRule) {
        self.url_rules.push(rule);
    }

    pub fn set_top_level_domains(
        &mut self,
        domains: &[TopLevelDomain<'_>],
    ) -> Result<(), BuildError> {
        let kind = SectionKind::TopLevelDomains;
        let entries =
            top_level_domains::build(domains).map_err(|_| BuildError::CarriedSection(kind))?;
        self.top_level_domains = vec![carried_section(kind, domains.len(), entries)?];
        Ok(())
    }

    pub fn set_program_rules(&mut self, rules: ProgramRules) {
        self.program_rules = Some(rules);
    }

    pub fn add_signature_program(
        &mut self,
        program: SignatureProgram,
    ) -> Result<SignatureProgramId, BuildError> {
        let id = u32::try_from(self.programs.len()).map_err(|_| BuildError::TooManySignatures)?;
        self.programs.push(program);
        Ok(SignatureProgramId(id))
    }

    pub fn run_no_signature_program(&mut self) {
        for program in &mut self.programs {
            program.body = None;
            program.proven_inert = true;
        }
    }

    pub fn add_container_signature(
        &mut self,
        signature: &ContainerSignature<'_>,
    ) -> Result<(), BuildError> {
        let name = self.add_name(signature.name, signature.indicator)?;
        self.containers.push(PendingContainer {
            name,
            signature: PendingContainerSignature {
                name: NameId(0),
                container: signature.container,
                container_size: signature.container_size,
                entry_name: signature.entry_name.clone(),
                compressed_size: signature.compressed_size,
                real_size: signature.real_size,
                encrypted: signature.encrypted,
                position: signature.position,
                stated_check: signature.stated_check,
            },
        });
        Ok(())
    }

    pub fn set_unwanted_category(&mut self, name: &str, category: UnwantedCategory<'_>) {
        self.unwanted_categories.insert(
            name.to_owned(),
            match category {
                UnwantedCategory::Named(text) => Some(text.to_owned()),
                UnwantedCategory::Unnamed => None,
            },
        );
    }

    pub fn set_report_windows(&mut self, group: SignatureGroup, windows: ReportWindows) {
        self.groups.entry(group).or_default().report_windows = Some(windows);
    }

    pub fn set_part_memory(&mut self, group: SignatureGroup, memory: PartMemory) {
        self.groups.entry(group).or_default().part_memory = memory;
    }

    pub fn describe_object_kind(&mut self, kind: ObjectKind, description: KindDescription) {
        self.kinds.insert(kind, description);
    }

    pub fn set_typing(&mut self, rules: TypingRules) {
        self.typing = Some(rules);
    }

    pub fn set_text_normalisation(&mut self, text: TextNormalisation) {
        self.text_normalisation = Some(text);
    }

    pub fn add_type_magic(
        &mut self,
        table: MagicTable,
        offset: u32,
        bytes: &[u8],
        found: ObjectKind,
    ) {
        self.magic.push(PendingMagic {
            table,
            offset,
            bytes: bytes.to_vec(),
            found,
        });
    }

    pub fn add_hash_signature(
        &mut self,
        signature: &HashSignature<'_>,
    ) -> Result<HashEntryId, BuildError> {
        let name = self.add_name(signature.name, signature.indicator)?;
        let key = PartitionKey {
            purpose: signature.purpose,
            category: signature.category,
            algorithm: signature.digest.algorithm(),
        };
        let id = HashEntryId(self.hash_count);
        self.hash_count = self
            .hash_count
            .checked_add(1)
            .ok_or(BuildError::TooManySignatures)?;
        self.partitions.entry(key).or_default().push(PendingHash {
            id,
            size: signature.size,
            digest: signature.digest,
            name,
        });
        Ok(id)
    }

    #[must_use]
    pub fn hash_buckets_with_repeated_keys(&self) -> Vec<HashBucket> {
        self.partitions
            .iter()
            .flat_map(|(key, own)| {
                buckets_by_size(*key, own, self.hashes_looked_up_beside(*key))
                    .into_iter()
                    .filter(repeats_a_digest)
            })
            .collect()
    }

    fn hashes_looked_up_beside(&self, key: PartitionKey) -> &[PendingHash] {
        match key.category {
            Category::Malware => &[],
            Category::PotentiallyUnwanted => self
                .partitions
                .get(&PartitionKey {
                    category: Category::Malware,
                    ..key
                })
                .map_or(&[], Vec::as_slice),
        }
    }

    pub fn withdraw_hash_signatures(&mut self, ids: impl IntoIterator<Item = HashEntryId>) {
        self.withdrawn_hashes.extend(ids);
    }

    pub fn finish(self) -> Result<Vec<u8>, BuildError> {
        let Self {
            databases,
            name_text,
            name_spans,
            partitions,
            hash_count: _,
            withdrawn_hashes,
            mut groups,
            kinds,
            typing,
            text_normalisation,
            magic,
            unwanted_categories,
            containers,
            engine_features,
            engine_alerts,
            certificate_rules,
            icon_groups,
            url_rules,
            top_level_domains,
            programs,
            program_rules,
            normalised_text_groups,
            parts_seen_beside,
            signatures_left_out,
            switched_off,
        } = self;
        kinds_found_have_distinct_priorities(&kinds, &groups)?;
        types_found_only_in_recognition(typing, &kinds, &groups)?;
        let (sorted_names, name_ids) = distinct_sorted_names(&name_text, &name_spans)?;
        let categories_section = categories_section(&unwanted_categories, &sorted_names)?;
        let hash_sections = hash_sections(partitions, &withdrawn_hashes, &name_ids)?;
        if let Some(enabled) = &engine_features {
            follow_the_switches(&mut groups, enabled)?;
        }
        let (pattern_sections, logical_sections, anchors) = pattern_sections(
            groups,
            &name_ids,
            &normalised_text_groups,
            &parts_seen_beside,
        )?;
        let selections_section = selections_section(&kinds, typing, &anchors)?;
        let containers_section = containers_section(containers, &name_ids)?;
        let mut sections = vec![databases_section(&databases)?];
        if !kinds.is_empty() || typing.is_some() || text_normalisation.is_some() {
            sections.push(Section {
                kind: SectionKind::ObjectKinds,
                qualifier: 0,
                item_count: u64::try_from(kinds.len()).map_err(|_| BuildError::TooManySections)?,
                bytes: object_kinds::build(
                    &kinds,
                    typing,
                    text_normalisation,
                    &matching_counts_of_groups(&pattern_sections, &logical_sections)?,
                )
                .map_err(BuildError::ObjectKinds)?,
            });
        }
        if !magic.is_empty() {
            sections.push(Section {
                kind: SectionKind::TypeMagic,
                qualifier: 0,
                item_count: u64::try_from(magic.len())
                    .map_err(|_| BuildError::TypeMagicTooLarge)?,
                bytes: type_magic::build(&magic).map_err(|_| BuildError::TypeMagicTooLarge)?,
            });
        }
        sections.extend(selections_section);
        sections.extend(pattern_sections);
        sections.extend(logical_sections);
        sections.extend(containers_section);
        sections.extend(carried_sections(
            engine_features,
            &certificate_rules,
            icon_groups.as_ref(),
            &url_rules,
            program_rules.as_ref(),
            &programs,
        )?);
        sections.extend(top_level_domains);
        sections.extend(engine_alerts_section(&engine_alerts, &name_ids)?);
        sections.extend(what_scans_leave_out(&switched_off, &signatures_left_out)?);
        sections.extend(categories_section);
        sections.extend(hash_sections);
        sections.push(Section {
            kind: SectionKind::Names,
            qualifier: 0,
            item_count: u64::try_from(sorted_names.len()).map_err(|_| BuildError::Names)?,
            bytes: names::build(&sorted_names).map_err(|_| BuildError::Names)?,
        });
        assemble(&sections)
    }
}

type SegmentedContents = Vec<Option<Vec<Vec<Segment>>>>;

fn segmented_contents(
    signature: &LogicalSignature<'_>,
    matched: MatchedContent,
) -> Result<SegmentedContents, BuildError> {
    let mut segmented = Vec::with_capacity(signature.subsignatures.len());
    for subsignature in signature.subsignatures {
        let Subsignature::Content(content) = subsignature else {
            segmented.push(None);
            continue;
        };
        let mut patterns = Vec::with_capacity(content.patterns.len());
        for pattern in &content.patterns {
            let segments = segments_of(pattern, matched).map_err(|reason| BuildError::Pattern {
                name: signature.name.to_owned(),
                reason,
            })?;
            patterns.push(if content.in_either_case {
                segments.into_iter().map(Segment::in_either_case).collect()
            } else {
                segments
            });
        }
        segmented.push(Some(patterns));
    }
    Ok(segmented)
}

fn expected_hits_of_subsignatures(
    subsignatures: &[Subsignature],
    segmented: &SegmentedContents,
    matched: MatchedContent,
) -> Vec<u64> {
    subsignatures
        .iter()
        .zip(segmented)
        .map(|(subsignature, patterns)| match (subsignature, patterns) {
            (Subsignature::Content(content), Some(patterns)) => {
                patterns.iter().fold(0u64, |hits, segments| {
                    hits.saturating_add(expected_hits(content.placement, segments, matched, &|_| 0))
                })
            }
            _ => u64::MAX,
        })
        .collect()
}

fn plug_in_aware_ceilings(expression: &Expression, subsignatures: &[Subsignature]) -> Vec<u32> {
    let mut ceilings = count_ceilings(expression, subsignatures.len());
    for subsignature in subsignatures {
        match subsignature {
            Subsignature::RegularExpression(regular) => {
                if let Some(trigger) = &regular.trigger {
                    for (ceiling, wanted) in ceilings
                        .iter_mut()
                        .zip(count_ceilings(trigger, subsignatures.len()))
                    {
                        *ceiling = (*ceiling).max(wanted);
                    }
                }
            }
            Subsignature::ByteComparison(comparison) => {
                if let Some(ceiling) = ceilings.get_mut(usize::from(comparison.subsignature)) {
                    *ceiling = (*ceiling).max(RECORDED_STARTS_OF_A_COMPARED_SUBSIGNATURE);
                }
            }
            Subsignature::Content(_) | Subsignature::Macro(_) | Subsignature::ImageFuzzyHash(_) => {
            }
        }
    }
    ceilings
}

fn follow_the_switches(
    groups: &mut BTreeMap<SignatureGroup, PendingGroup>,
    enabled: &[EngineFeature],
) -> Result<(), BuildError> {
    for (group, pending) in groups {
        pending
            .plug_ins
            .follow_the_switches(enabled)
            .map_err(|reason| BuildError::PlugIns {
                group: *group,
                reason,
            })?;
    }
    Ok(())
}

fn add_plug_in(
    plug_ins: &mut PendingPlugIns,
    signature: LogicalSignatureId,
    subsignature: u16,
    model: &Subsignature,
    subsignature_count: usize,
) {
    match model {
        Subsignature::RegularExpression(expression) => {
            plug_ins.expressions.push(PendingExpression {
                signature,
                subsignature,
                expression: expression.clone(),
                subsignature_count,
            });
        }
        Subsignature::ByteComparison(comparison) => plug_ins.comparisons.push(PendingComparison {
            signature,
            subsignature,
            comparison: comparison.clone(),
        }),
        Subsignature::ImageFuzzyHash(hash) => plug_ins.image_hashes.push(PendingImageHash {
            signature,
            subsignature,
            hash: *hash,
        }),
        Subsignature::Content(_) | Subsignature::Macro(_) => {}
    }
}

fn what_scans_leave_out(
    switched_off: &[SwitchedOffByALine],
    signatures_left_out: &[SignaturesLeftOut],
) -> Result<Vec<Section>, BuildError> {
    let mut sections = Vec::new();
    if !switched_off.is_empty() {
        sections.push(carried_section(
            SectionKind::SwitchedOff,
            switched_off.len(),
            switched_off::build(switched_off)
                .map_err(|_| BuildError::CarriedSection(SectionKind::SwitchedOff))?,
        )?);
    }
    if !signatures_left_out.is_empty() {
        sections.push(carried_section(
            SectionKind::SignaturesLeftOut,
            signatures_left_out.len(),
            signatures_left_out::build(signatures_left_out)
                .map_err(|_| BuildError::SignaturesLeftOutTooLarge)?,
        )?);
    }
    Ok(sections)
}

fn carried_section(
    kind: SectionKind,
    item_count: usize,
    bytes: Vec<u8>,
) -> Result<Section, BuildError> {
    Ok(Section {
        kind,
        qualifier: 0,
        item_count: u64::try_from(item_count).map_err(|_| BuildError::CarriedSection(kind))?,
        bytes,
    })
}

fn carried_sections(
    engine_features: Option<Vec<EngineFeature>>,
    certificate_rules: &[CertificateRule],
    icon_groups: Option<&IconGroups>,
    url_rules: &[UrlRule],
    program_rules: Option<&ProgramRules>,
    programs: &[SignatureProgram],
) -> Result<Vec<Section>, BuildError> {
    let mut sections = Vec::new();
    if let Some(enabled) = engine_features {
        sections.push(carried_section(
            SectionKind::EngineFeatures,
            enabled.len(),
            engine_features::build(&enabled),
        )?);
    }
    if !certificate_rules.is_empty() {
        let kind = SectionKind::CertificateRules;
        sections.push(carried_section(
            kind,
            certificate_rules.len(),
            certificate_rules::build(certificate_rules)
                .map_err(|_| BuildError::CarriedSection(kind))?,
        )?);
    }
    if let Some(groups) = icon_groups {
        let kind = SectionKind::IconSignatures;
        sections.push(carried_section(
            kind,
            groups.signatures.len(),
            icon_signatures::build(groups).map_err(|_| BuildError::CarriedSection(kind))?,
        )?);
    }
    if !url_rules.is_empty() {
        sections.push(carried_section(
            SectionKind::UrlRules,
            url_rules.len(),
            url_rules::build(url_rules).map_err(BuildError::UrlRules)?,
        )?);
    }
    if !programs.is_empty() {
        let kind = SectionKind::SignaturePrograms;
        let rules = program_rules.ok_or(BuildError::ProgramRulesMissing)?;
        sections.push(carried_section(
            kind,
            programs.len(),
            signature_programs::build(rules, programs).map_err(BuildError::SignaturePrograms)?,
        )?);
    }
    Ok(sections)
}

fn containers_section(
    containers: Vec<PendingContainer>,
    name_ids: &[NameId],
) -> Result<Option<Section>, BuildError> {
    if containers.is_empty() {
        return Ok(None);
    }
    let count = containers.len();
    let mut in_test_order = Vec::with_capacity(count);
    for pending in containers.into_iter().rev() {
        let mut signature = pending.signature;
        signature.name = name_id(name_ids, pending.name)?;
        in_test_order.push(signature);
    }
    Ok(Some(Section {
        kind: SectionKind::ContainerSignatures,
        qualifier: 0,
        item_count: u64::try_from(count).map_err(|_| BuildError::TooManySections)?,
        bytes: container_signatures::build(&in_test_order)
            .map_err(BuildError::ContainerSignatures)?,
    }))
}

fn engine_alerts_section(
    engine_alerts: &[(EngineAlert, u32)],
    name_ids: &[NameId],
) -> Result<Option<Section>, BuildError> {
    if engine_alerts.is_empty() {
        return Ok(None);
    }
    let named = engine_alerts
        .iter()
        .map(|(alert, name)| Ok((*alert, name_id(name_ids, *name)?)))
        .collect::<Result<Vec<_>, BuildError>>()?;
    carried_section(
        SectionKind::EngineAlerts,
        named.len(),
        engine_alerts::build(&named),
    )
    .map(Some)
}

fn categories_section(
    categories: &BTreeMap<String, Option<String>>,
    sorted_names: &[(&str, Indicator)],
) -> Result<Option<Section>, BuildError> {
    if categories.is_empty() {
        return Ok(None);
    }
    let mut entries = Vec::with_capacity(categories.len());
    for (name, category) in categories {
        let Ok(position) = sorted_names.binary_search_by(|(sorted, _)| (*sorted).cmp(name)) else {
            continue;
        };
        let id = NameId(u32::try_from(position).map_err(|_| BuildError::UnwantedCategories)?);
        entries.push((id, category.as_deref()));
    }
    entries.sort_by_key(|(id, _)| *id);
    Ok(Some(Section {
        kind: SectionKind::UnwantedCategories,
        qualifier: 0,
        item_count: u64::try_from(entries.len()).map_err(|_| BuildError::UnwantedCategories)?,
        bytes: unwanted_categories::build(&entries).map_err(|_| BuildError::UnwantedCategories)?,
    }))
}

fn name_id(name_ids: &[NameId], pending: u32) -> Result<NameId, BuildError> {
    usize::try_from(pending)
        .ok()
        .and_then(|index| name_ids.get(index))
        .copied()
        .ok_or(BuildError::Names)
}

fn buckets_by_size(
    key: PartitionKey,
    own: &[PendingHash],
    beside: &[PendingHash],
) -> Vec<HashBucket> {
    let mut hashes: Vec<&PendingHash> = own.iter().collect();
    let mut ids_beside: BTreeMap<HashedSize, BTreeSet<HashEntryId>> = BTreeMap::new();
    if !beside.is_empty() {
        let sizes: BTreeSet<HashedSize> = own.iter().map(|hash| hash.size).collect();
        for hash in beside.iter().filter(|hash| sizes.contains(&hash.size)) {
            hashes.push(hash);
            ids_beside.entry(hash.size).or_default().insert(hash.id);
        }
    }
    hashes.sort_unstable_by_key(|hash| (hash.size, hash.id));
    hashes
        .chunk_by(|one, other| one.size == other.size)
        .filter_map(|of_one_size| {
            of_one_size.first().map(|first| HashBucket {
                key,
                size: first.size,
                entries_in_load_order: of_one_size
                    .iter()
                    .map(|hash| (hash.id, hash.digest))
                    .collect(),
                looked_up_beside: ids_beside.remove(&first.size).unwrap_or_default(),
            })
        })
        .collect()
}

fn repeats_a_digest(bucket: &HashBucket) -> bool {
    let mut digests: Vec<&Digest> = bucket
        .entries_in_load_order
        .iter()
        .map(|(_, digest)| digest)
        .collect();
    digests.sort_unstable();
    digests.windows(2).any(|pair| pair.first() == pair.last())
}

fn hash_sections(
    partitions: BTreeMap<PartitionKey, Vec<PendingHash>>,
    withdrawn: &BTreeSet<HashEntryId>,
    name_ids: &[NameId],
) -> Result<Vec<Section>, BuildError> {
    let mut size_sections = Vec::new();
    let mut filter_sections = Vec::new();
    let mut entry_sections = Vec::new();
    for (key, pending) in partitions {
        let entries = pending
            .into_iter()
            .filter(|hash| !withdrawn.contains(&hash.id))
            .map(|hash| {
                Ok(PendingEntry {
                    size: hash.size,
                    digest: hash.digest.bytes().to_vec(),
                    name: name_id(name_ids, hash.name)?,
                })
            })
            .collect::<Result<Vec<_>, BuildError>>()?;
        let built = hash_partition::build(key.algorithm, entries).map_err(|reason| {
            BuildError::HashPartition {
                key,
                reason: match reason {
                    PartitionNotBuilt::TooLarge => "too many entries".to_owned(),
                    PartitionNotBuilt::Filter(_) => {
                        "the filter could not be constructed".to_owned()
                    }
                },
            }
        })?;
        let item_count =
            u64::try_from(built.entry_count).map_err(|_| BuildError::TooManySignatures)?;
        let qualifier = key.qualifier();
        let section = |kind, bytes| Section {
            kind,
            qualifier,
            item_count,
            bytes,
        };
        size_sections.push(section(SectionKind::HashSizes, built.sizes));
        filter_sections.push(section(SectionKind::HashFilter, built.filter));
        entry_sections.push(section(SectionKind::HashEntries, built.entries));
    }
    size_sections.extend(filter_sections);
    size_sections.extend(entry_sections);
    Ok(size_sections)
}

fn sections_of_kind(sections: &[Section], kind: SectionKind) -> BTreeMap<SignatureGroup, &[u8]> {
    sections
        .iter()
        .filter(|section| section.kind == kind)
        .map(|section| (SignatureGroup(section.qualifier), section.bytes.as_slice()))
        .collect()
}

fn pass_of(in_gate: bool, placement: Placement) -> MatchingPass {
    if in_gate || placement != Placement::Anywhere {
        MatchingPass::Main
    } else {
        MatchingPass::Second
    }
}

fn place_bytes_of(patterns: &[Vec<Segment>]) -> u64 {
    place_bytes_of_the_forms(
        patterns
            .iter()
            .filter(|segments| segments.len() > 1)
            .filter_map(|segments| segments.last())
            .filter(|last| last.shortest != last.longest)
            .map(|last| last.longest),
    )
}

fn matching_counts_of_groups(
    pattern_sections: &[Section],
    logical_sections: &[Section],
) -> Result<BTreeMap<SignatureGroup, MatchingCounts>, BuildError> {
    let patterns = sections_of_kind(pattern_sections, SectionKind::PatternGroup);
    let logicals = sections_of_kind(logical_sections, SectionKind::LogicalGroup);
    let macros = sections_of_kind(logical_sections, SectionKind::MacroSubsignatures);
    patterns
        .keys()
        .chain(logicals.keys())
        .map(|group| {
            let pattern = patterns
                .get(group)
                .map(|bytes| {
                    PatternGroup::read(bytes)
                        .map_err(|_| BuildError::GroupUnreadAfterBuilding(*group))
                })
                .transpose()?;
            let logical = logicals
                .get(group)
                .map(|bytes| {
                    LogicalGroup::read(bytes)
                        .map_err(|_| BuildError::GroupUnreadAfterBuilding(*group))
                })
                .transpose()?;
            let macros = macros
                .get(group)
                .map(|bytes| {
                    MacroSubsignatures::read(bytes)
                        .map_err(|_| BuildError::GroupUnreadAfterBuilding(*group))
                })
                .transpose()?;
            Ok((
                *group,
                MatchingCounts::of_a_group(pattern.as_ref(), logical.as_ref(), macros.as_ref()),
            ))
        })
        .collect()
}

fn seek_what_macros_wait_for(
    groups: &mut BTreeMap<SignatureGroup, PendingGroup>,
    parts_seen_beside: &BTreeMap<SignatureGroup, SignatureGroup>,
) -> Result<(), BuildError> {
    let too_many = |_| BuildError::TooManySignatures;
    let with_macros: Vec<SignatureGroup> = groups
        .iter()
        .filter(|(_, pending)| !pending.macros.is_empty())
        .map(|(group, _)| *group)
        .collect();
    for group in with_macros {
        let Some(mut macros) = groups
            .get_mut(&group)
            .map(|pending| std::mem::take(&mut pending.macros))
        else {
            continue;
        };
        let bodies = macros
            .bodies_waited_for()
            .map_err(|reason| body_not_seen("", reason))?;
        if let Some(furthest) = macros.furthest_part_of_a_group() {
            for beside in [Some(&group), parts_seen_beside.get(&group)]
                .into_iter()
                .flatten()
            {
                let Some(pending) = groups.get_mut(beside) else {
                    continue;
                };
                for (id, pattern) in pending.patterns.iter().enumerate() {
                    let id = PatternSignatureId(u32::try_from(id).map_err(too_many)?);
                    macros
                        .see_beside(*beside, id, &pattern.segments, furthest)
                        .map_err(too_many)?;
                }
                pending
                    .seek_parts_found_only_behind_the_one_before(furthest)
                    .map_err(too_many)?;
            }
        }
        if let Some(pending) = groups.get_mut(&group) {
            pending.macros = macros;
            pending.seek(bodies);
        }
    }
    Ok(())
}

fn patterns_as_recorded(
    patterns: Vec<PendingPattern>,
    name_ids: &[NameId],
    numbers_of_bodies: &BTreeMap<usize, MacroBodyId>,
) -> Result<Vec<PendingPatternSignature>, BuildError> {
    patterns
        .into_iter()
        .map(|pattern| {
            Ok(PendingPatternSignature {
                outcome: match pattern.outcome {
                    PendingOutcome::Detection(name) => {
                        RecordedOutcome::Detection(name_id(name_ids, name)?)
                    }
                    PendingOutcome::TypeFound(finding) => RecordedOutcome::TypeFound(finding),
                    PendingOutcome::Subsignature { logical, index } => {
                        RecordedOutcome::Subsignature { logical, index }
                    }
                    PendingOutcome::SeenByMacros(body) => RecordedOutcome::SeenByMacros(
                        body.number_in(numbers_of_bodies)
                            .ok_or(BuildError::TooManySignatures)?,
                    ),
                    PendingOutcome::PartBesideMacros { pattern, segment } => {
                        RecordedOutcome::PartBesideMacros { pattern, segment }
                    }
                },
                category: pattern.category,
                placement: pattern.placement,
                report_rank: pattern.report_rank,
                pass: pattern.pass,
                segments: pattern.segments,
            })
        })
        .collect()
}

fn pattern_sections(
    mut groups: BTreeMap<SignatureGroup, PendingGroup>,
    name_ids: &[NameId],
    normalised_text_groups: &BTreeSet<SignatureGroup>,
    parts_seen_beside: &BTreeMap<SignatureGroup, SignatureGroup>,
) -> Result<PatternSections, BuildError> {
    seek_what_macros_wait_for(&mut groups, parts_seen_beside)?;
    let mut sections = Vec::with_capacity(groups.len());
    let mut logical_sections = Vec::new();
    let mut anchors = BTreeMap::new();
    for (group, mut pending_group) in groups {
        let content = if normalised_text_groups.contains(&group) {
            MatchedContent::NormalisedText
        } else {
            MatchedContent::AnyBytes
        };
        let shared = windows_shared_between_segments(&pending_group.patterns);
        let sharing_penalty = |window: &[u8]| sharing_penalty_of(&shared, window);
        for pattern in &mut pending_group.patterns {
            for segment in &mut pattern.segments {
                segment.choose_anchor_again(content, &sharing_penalty);
            }
        }
        choose_gates_again(&mut pending_group, content, &sharing_penalty);
        if pending_group.macros.furthest_part_of_a_group().is_some() {
            pending_group.meet_every_part_in_the_main_pass();
        }
        let numbers_of_bodies = pending_group
            .macros
            .numbers_of_bodies()
            .map_err(|_| BuildError::TooManySignatures)?;
        if !pending_group.logical.is_empty() {
            logical_sections.push(logical_section(group, pending_group.logical, name_ids)?);
        }
        if !pending_group.macros.is_empty() {
            logical_sections.push(Section {
                kind: SectionKind::MacroSubsignatures,
                qualifier: group.0,
                item_count: u64::try_from(pending_group.macros.macro_count())
                    .map_err(|_| BuildError::TooManySignatures)?,
                bytes: macro_subsignatures::build(pending_group.macros)
                    .map_err(|_| BuildError::TooManySignatures)?,
            });
        }
        if !pending_group.plug_ins.is_empty() {
            logical_sections.push(Section {
                kind: SectionKind::PlugInSubsignatures,
                qualifier: group.0,
                item_count: u64::try_from(
                    pending_group
                        .plug_ins
                        .expressions
                        .len()
                        .saturating_add(pending_group.plug_ins.comparisons.len())
                        .saturating_add(pending_group.plug_ins.image_hashes.len()),
                )
                .map_err(|_| BuildError::TooManySignatures)?,
                bytes: plug_in_subsignatures::build(&pending_group.plug_ins)
                    .map_err(|reason| BuildError::PlugIns { group, reason })?,
            });
        }
        if pending_group.patterns.is_empty() && pending_group.plug_ins.is_empty() {
            continue;
        }
        let mut pending =
            patterns_as_recorded(pending_group.patterns, name_ids, &numbers_of_bodies)?;
        steer_long_anchors_off_runs(&mut pending, content, &sharing_penalty);
        let built = pattern_group::build(
            &pending,
            pending_group.report_windows,
            pending_group.part_memory,
        )
        .map_err(|reason| BuildError::PatternGroup { group, reason })?;
        anchors.insert(group, built.main_anchors);
        sections.push(Section {
            kind: SectionKind::PatternGroup,
            qualifier: group.0,
            item_count: u64::try_from(built.signature_count)
                .map_err(|_| BuildError::TooManySignatures)?,
            bytes: built.bytes,
        });
    }
    Ok((sections, logical_sections, anchors))
}

const SHARING_PENALTY_PER_DOUBLING: u32 = 32;

fn windows_shared_between_segments(
    patterns: &[PendingPattern],
) -> BTreeMap<[u8; LONG_ANCHOR_LENGTH], u32> {
    let mut shared: BTreeMap<[u8; LONG_ANCHOR_LENGTH], u32> = BTreeMap::new();
    for segment in patterns.iter().flat_map(|pattern| &pattern.segments) {
        for window in segment.anchor_windows() {
            let count = shared.entry(window).or_insert(0);
            *count = count.saturating_add(1);
        }
    }
    shared
}

fn sharing_penalty_of(shared: &BTreeMap<[u8; LONG_ANCHOR_LENGTH], u32>, window: &[u8]) -> u32 {
    <[u8; LONG_ANCHOR_LENGTH]>::try_from(window)
        .ok()
        .map(|mut window| {
            window.make_ascii_lowercase();
            window
        })
        .and_then(|window| shared.get(&window))
        .map_or(0, |count| {
            SHARING_PENALTY_PER_DOUBLING.saturating_mul(
                u32::BITS
                    .saturating_sub(count.leading_zeros())
                    .saturating_sub(1),
            )
        })
}

fn choose_gates_again(
    group: &mut PendingGroup,
    content: MatchedContent,
    sharing_penalty: &dyn Fn(&[u8]) -> u32,
) {
    let patterns = &mut group.patterns;
    for logical in &mut group.logical {
        let Some(expression) = &logical.gated_by else {
            continue;
        };
        let patterns_of = |subsignature: &PendingSubsignature| {
            let first = subsignature
                .pattern
                .and_then(|id| usize::try_from(id.0).ok())
                .unwrap_or(usize::MAX);
            first..first.saturating_add(usize::from(subsignature.pattern_count))
        };
        let hits: Vec<u64> = logical
            .subsignatures
            .iter()
            .map(|subsignature| {
                patterns
                    .get(patterns_of(subsignature))
                    .map_or(u64::MAX, |of_subsignature| {
                        of_subsignature.iter().fold(0u64, |hits, pattern| {
                            hits.saturating_add(expected_hits(
                                pattern.placement,
                                &pattern.segments,
                                content,
                                sharing_penalty,
                            ))
                        })
                    })
            })
            .collect();
        let gate = gate_of(expression, &|index| {
            hits.get(usize::from(index)).copied().unwrap_or(u64::MAX)
        });
        for (index, subsignature) in logical.subsignatures.iter_mut().enumerate() {
            if subsignature.pattern.is_none() {
                continue;
            }
            let in_gate = gate
                .as_ref()
                .is_none_or(|gate| u16::try_from(index).is_ok_and(|index| gate.contains(&index)));
            let anywhere = logical.placed_anywhere.get(index).copied().unwrap_or(false);
            let pass = if in_gate || !anywhere {
                MatchingPass::Main
            } else {
                MatchingPass::Second
            };
            subsignature.pass = pass;
            for pattern in patterns
                .get_mut(patterns_of(subsignature))
                .unwrap_or_default()
            {
                pattern.pass = pass;
            }
        }
    }
}

type PatternSections = (
    Vec<Section>,
    Vec<Section>,
    BTreeMap<SignatureGroup, GroupAnchors>,
);

fn selections_section(
    kinds: &BTreeMap<ObjectKind, KindDescription>,
    typing: Option<TypingRules>,
    anchors: &BTreeMap<SignatureGroup, GroupAnchors>,
) -> Result<Option<Section>, BuildError> {
    let present = |groups: &[SignatureGroup]| -> Vec<SignatureGroup> {
        groups
            .iter()
            .copied()
            .filter(|group| anchors.contains_key(group))
            .collect()
    };
    let recognition = typing.and_then(|typing| typing.recognition_group);
    let mut selections: BTreeSet<Vec<SignatureGroup>> = BTreeSet::new();
    for description in kinds.values() {
        selections.insert(present(&description.groups));
        if let Some(recognition) = recognition {
            let mut with_recognition = description.groups.clone();
            with_recognition.push(recognition);
            selections.insert(present(&with_recognition));
        }
        if let Some(again) = description
            .matched_again_as
            .and_then(|again_as| kinds.get(&again_as))
        {
            let not_matched_before: Vec<SignatureGroup> = again
                .groups
                .iter()
                .copied()
                .filter(|group| !description.groups.contains(group))
                .collect();
            selections.insert(present(&not_matched_before));
        }
    }
    if let Some(recognition) = recognition {
        selections.insert(present(&[recognition]));
    }
    selections.remove(&Vec::new());
    if selections.is_empty() {
        return Ok(None);
    }
    let selections: Vec<Vec<SignatureGroup>> = selections.into_iter().collect();
    Ok(Some(Section {
        kind: SectionKind::SelectionFilters,
        qualifier: 0,
        item_count: u64::try_from(selections.len()).map_err(|_| BuildError::TooManySections)?,
        bytes: selection_filters::build(&selections, &|group| anchors.get(&group))
            .map_err(|_| BuildError::SelectionFilters)?,
    }))
}

fn logical_section(
    group: SignatureGroup,
    pending: Vec<PendingLogical>,
    name_ids: &[NameId],
) -> Result<Section, BuildError> {
    let signatures = pending
        .into_iter()
        .map(|logical| {
            Ok(PendingLogicalSignature {
                name: name_id(name_ids, logical.name)?,
                outcome: logical.outcome,
                category: logical.category,
                steps: logical.steps,
                subsignatures: logical.subsignatures,
                conditions: logical.conditions,
                holds_with_no_matches: logical.holds_with_no_matches,
            })
        })
        .collect::<Result<Vec<_>, BuildError>>()?;
    let built = logical_group::build(&signatures)
        .map_err(|reason| BuildError::LogicalGroup { group, reason })?;
    Ok(Section {
        kind: SectionKind::LogicalGroup,
        qualifier: group.0,
        item_count: u64::try_from(built.signature_count)
            .map_err(|_| BuildError::TooManySignatures)?,
        bytes: built.bytes,
    })
}

type DistinctNames<'a> = (Vec<(&'a str, Indicator)>, Vec<NameId>);

fn distinct_sorted_names<'a>(
    name_text: &'a str,
    name_spans: &[NameSpan],
) -> Result<DistinctNames<'a>, BuildError> {
    let text = |index: usize| {
        let span = name_spans.get(index)?;
        name_text.get(span.start..span.end)
    };
    let mut order: Vec<usize> = (0..name_spans.len()).collect();
    order.sort_by(|left, right| text(*left).cmp(&text(*right)));
    let mut sorted: Vec<(&str, Indicator)> = Vec::new();
    let mut ids = vec![NameId(0); name_spans.len()];
    for index in order {
        let name = text(index).ok_or(BuildError::Names)?;
        let indicator = name_spans.get(index).ok_or(BuildError::Names)?.indicator;
        match sorted.last() {
            Some((last, last_indicator)) if *last == name => {
                if *last_indicator != indicator {
                    return Err(BuildError::NameWithTwoIndicators {
                        name: name.to_owned(),
                    });
                }
            }
            _ => sorted.push((name, indicator)),
        }
        let id = sorted
            .len()
            .checked_sub(1)
            .and_then(|id| u32::try_from(id).ok())
            .ok_or(BuildError::Names)?;
        *ids.get_mut(index).ok_or(BuildError::Names)? = NameId(id);
    }
    Ok((sorted, ids))
}

fn databases_section(databases: &[DatabaseRecord]) -> Result<Section, BuildError> {
    let mut sorted: Vec<&DatabaseRecord> = databases.iter().collect();
    sorted.sort_by(|left, right| left.name.cmp(&right.name));
    let mut bytes = Vec::new();
    for database in &sorted {
        let mut name = [0u8; DATABASE_NAME_LENGTH];
        for (slot, byte) in name.iter_mut().zip(database.name.bytes()) {
            *slot = byte;
        }
        let entry = DatabaseEntry {
            name,
            version: U32::new(database.version),
            declared_signature_count: U32::new(database.declared_signature_count),
            functionality_level: U32::new(database.functionality_level),
            provenance: U32::new(provenance_code(database.provenance)),
            built_recorded: U32::new(u32::from(database.built.is_some())),
            built: I64::new(database.built.map_or(0, |built| built.0)),
        };
        bytes.extend_from_slice(entry.as_bytes());
    }
    Ok(Section {
        kind: SectionKind::Databases,
        qualifier: 0,
        item_count: u64::try_from(sorted.len()).map_err(|_| BuildError::TooManySections)?,
        bytes,
    })
}

#[must_use]
pub(crate) const fn provenance_code(provenance: Provenance) -> u32 {
    match provenance {
        Provenance::DetachedSignatureVerified => 1,
        Provenance::HeaderSignatureVerified => 2,
        Provenance::IndexSignatureVerified => 3,
        Provenance::UnsignedContainer => 4,
    }
}

fn assemble(sections: &[Section]) -> Result<Vec<u8>, BuildError> {
    let header_length = std::mem::size_of::<Header>();
    let entry_length = std::mem::size_of::<DirectoryEntry>();
    let head_length = sections
        .len()
        .checked_mul(entry_length)
        .and_then(|directory| directory.checked_add(header_length))
        .and_then(|used| used.checked_add(CHECKSUM_LENGTH))
        .ok_or(BuildError::TooManySections)?;
    let mut image = vec![0u8; head_length.next_multiple_of(SECTION_ALIGNMENT)];
    let mut directory = Vec::with_capacity(sections.len());
    for section in sections {
        let offset = image.len();
        image.extend_from_slice(&section.bytes);
        let padded = image.len().next_multiple_of(SECTION_ALIGNMENT);
        image.resize(padded, 0);
        directory.push(DirectoryEntry {
            kind: U32::new(section.kind.code()),
            qualifier: U32::new(section.qualifier),
            offset: U64::new(u64::try_from(offset).map_err(|_| BuildError::TooManySections)?),
            length: U64::new(
                u64::try_from(section.bytes.len()).map_err(|_| BuildError::TooManySections)?,
            ),
            item_count: U64::new(section.item_count),
            checksum: Sha256::digest(&section.bytes).into(),
        });
    }
    let header = Header {
        magic: MAGIC,
        layout_version: U32::new(LAYOUT_VERSION),
        byte_order: U32::new(BYTE_ORDER_MARK),
        file_length: U64::new(u64::try_from(image.len()).map_err(|_| BuildError::TooManySections)?),
        section_count: U32::new(
            u32::try_from(sections.len()).map_err(|_| BuildError::TooManySections)?,
        ),
        reserved: U32::new(0),
    };
    let mut head = header.as_bytes().to_vec();
    head.extend_from_slice(directory.as_bytes());
    let checksum: [u8; CHECKSUM_LENGTH] = Sha256::digest(&head).into();
    head.extend_from_slice(&checksum);
    image
        .get_mut(..head.len())
        .ok_or(BuildError::TooManySections)?
        .copy_from_slice(&head);
    Ok(image)
}

fn kinds_found_have_distinct_priorities(
    kinds: &BTreeMap<ObjectKind, KindDescription>,
    groups: &BTreeMap<SignatureGroup, PendingGroup>,
) -> Result<(), BuildError> {
    let found: BTreeSet<ObjectKind> = groups
        .values()
        .flat_map(|group| &group.patterns)
        .filter_map(|pattern| match pattern.outcome {
            PendingOutcome::TypeFound(finding) => Some(finding.found),
            PendingOutcome::Detection(_)
            | PendingOutcome::Subsignature { .. }
            | PendingOutcome::SeenByMacros(_)
            | PendingOutcome::PartBesideMacros { .. } => None,
        })
        .collect();
    let mut found_with_priority: BTreeMap<u32, ObjectKind> = BTreeMap::new();
    for kind in found {
        let Some(description) = kinds.get(&kind) else {
            continue;
        };
        let priority = description.recognition.priority;
        if let Some(first) = found_with_priority.insert(priority, kind) {
            return Err(BuildError::RecognitionPriorityShared {
                first,
                second: kind,
                priority,
            });
        }
    }
    Ok(())
}

fn types_found_only_in_recognition(
    typing: Option<TypingRules>,
    kinds: &BTreeMap<ObjectKind, KindDescription>,
    groups: &BTreeMap<SignatureGroup, PendingGroup>,
) -> Result<(), BuildError> {
    let recognition = typing.and_then(|rules| rules.recognition_group);
    let beyond_the_reference = typing.and_then(|rules| rules.recognition_beyond_the_reference);
    let found_by_debar_alone = |kind: ObjectKind| {
        kinds
            .get(&kind)
            .is_some_and(|description| description.recognition.found_by == FoundBy::DebarAlone)
    };
    for (group, pending) in groups {
        for pattern in &pending.patterns {
            let PendingOutcome::TypeFound(finding) = pattern.outcome else {
                continue;
            };
            let held_where_it_may_be = recognition == Some(*group)
                || (beyond_the_reference == Some(*group) && found_by_debar_alone(finding.found));
            if !held_where_it_may_be {
                return Err(BuildError::TypeFoundOutsideRecognition { group: *group });
            }
        }
    }
    Ok(())
}
