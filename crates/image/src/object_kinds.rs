use std::collections::BTreeMap;

use zerocopy::little_endian::{U16, U32, U64};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::matching_counts::{COUNTED_FIELDS, MatchingCounts};
use crate::model::{ByteSet, SignatureGroup};
use crate::object_kind::ObjectKind;

const ALWAYS_REPLACES: u8 = 1;
const LEFT_FOR_THE_FULL_SCAN: u8 = 2;
const ENDS_RECOGNITION: u8 = 4;
const EXECUTABLE: u8 = 8;
const OWN_BYTES_MATCHED: u8 = 16;
const RECOGNISES_TYPES_IN_FULL_SCAN: u8 = 32;
const FOUND_BY_DEBAR_ALONE: u8 = 64;
const OWN_BYTES_MATCHED_BY_DEBAR_ALONE: u8 = 128;
const NO_KIND: u16 = 0;
const NOT_NORMALISED: u32 = 0;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KindDescription {
    pub format_name: String,
    pub groups: Vec<SignatureGroup>,
    pub recognition: RecognitionRank,
    pub own_bytes: OwnBytes,
    pub matched_again_as: Option<ObjectKind>,
    pub found_in_full_scan_retypes: Vec<ObjectKind>,
    pub found_at_an_offset: Option<FoundAtAnOffset>,
    pub executable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FoundAtAnOffset {
    Recorded,
    RetypesTheObject {
        hosts: Hosts,
    },
    Embedded {
        object: EmbeddedObject,
        hosts: Hosts,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Hosts {
    Any,
    OnlyIn(Vec<ObjectKind>),
    NotIn(Vec<ObjectKind>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EmbeddedObject {
    pub scanned_as: ObjectKind,
    pub starts_before_the_match: u16,
    pub recorded: OffsetsRecorded,
    pub held_starts: HeldStarts,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OffsetsRecorded {
    UpToTheTypingRulesCount,
    UpToTheFileCount,
    OnlyInItsHostsUpToTheFileCountInItsOwnKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeldStarts {
    CompletingStartFirst,
    InTheOrderHeld,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OffsetAction {
    Recorded,
    RetypesTheObject,
    Embedded(EmbeddedObject),
}

impl OffsetAction {
    const fn kind(self) -> OffsetActionKind {
        match self {
            Self::Recorded => OffsetActionKind::Recorded,
            Self::RetypesTheObject => OffsetActionKind::RetypesTheObject,
            Self::Embedded(_) => OffsetActionKind::Embedded,
        }
    }
}

const NOT_RECORDED: u8 = 0;
const RECORDED: u8 = 1;
const RETYPES_THE_OBJECT: u8 = 2;
const EMBEDDED: u8 = 3;
const CAPPED_BY_THE_TYPING_RULES: u16 = 0;
const CAPPED_BY_THE_FILE_COUNT: u16 = 1;
const ONLY_IN_ITS_HOSTS_CAPPED_BY_THE_FILE_COUNT_IN_ITS_OWN_KIND: u16 = 2;
const COMPLETING_START_FIRST: u8 = 0;
const IN_THE_ORDER_HELD: u8 = 1;
const ANY_HOST: u8 = 0;
const ONLY_IN_HOSTS: u8 = 1;
const NOT_IN_HOSTS: u8 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RecognitionRank {
    pub priority: u32,
    pub always_replaces: bool,
    pub left_for_the_full_scan: bool,
    pub ends_recognition: bool,
    pub found_by: FoundBy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FoundBy {
    #[default]
    TheReference,
    DebarAlone,
}

impl RecognitionRank {
    #[must_use]
    pub fn replaces(self, winning_priority: Option<u32>) -> bool {
        if self.found_by == FoundBy::DebarAlone {
            return false;
        }
        self.ends_recognition
            || self.always_replaces
            || winning_priority.is_none_or(|priority| self.priority > priority)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnBytes {
    NotMatched,
    MatchedByDebarAlone {
        as_kind: ObjectKind,
    },
    Matched {
        as_kind: Option<ObjectKind>,
        recognising_types: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WideTextRetry {
    pub found: ObjectKind,
    pub becomes: ObjectKind,
    pub in_a_marked_encoding_becomes: Option<ObjectKind>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypingRules {
    pub prefix_length: u32,
    pub recognition_group: Option<SignatureGroup>,
    pub entries_beyond_the_reference: u32,
    pub recognition_beyond_the_reference: Option<SignatureGroup>,
    pub text_bytes: ByteSet,
    pub wide_text_retry: Option<WideTextRetry>,
    pub most_found_at_offsets: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TextNormalisation {
    pub normalised_in_pieces_of: u32,
    pub of_texts_found_to_be_pages: bool,
    pub trusted: NormalisedTextTrusted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NormalisedTextTrusted {
    WithItsTextAlone,
    ByItsOwnHashToo,
    ByItsOwnHashTooWhereUnwantedSignaturesAreMatched,
}

impl NormalisedTextTrusted {
    const ALL: [Self; 3] = [
        Self::WithItsTextAlone,
        Self::ByItsOwnHashToo,
        Self::ByItsOwnHashTooWhereUnwantedSignaturesAreMatched,
    ];

    const fn code(self) -> u32 {
        match self {
            Self::WithItsTextAlone => 0,
            Self::ByItsOwnHashToo => 1,
            Self::ByItsOwnHashTooWhereUnwantedSignaturesAreMatched => 2,
        }
    }

    fn of_code(code: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|trusted| trusted.code() == code)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KindsNotBuilt {
    TooLarge,
    FoundByDebarAloneButRetypingItsHost(ObjectKind),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KindsMalformed {
    Layout,
    UnknownKind,
    FoundByDebarAloneButRetypingItsHost,
    MatchingCountsUnderstated,
}

#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
struct KindsHeader {
    prefix_length: U32,
    has_recognition_group: U32,
    recognition_group: U32,
    entries_beyond_the_reference: U32,
    has_recognition_beyond_the_reference: U32,
    recognition_beyond_the_reference: U32,
    text_bytes: [u8; 32],
    wide_text_found: U16,
    wide_text_becomes: U16,
    wide_text_in_a_marked_encoding_becomes: U16,
    most_found_at_offsets: U32,
    text_normalised_in_pieces_of: U32,
    texts_found_to_be_pages_normalised: U32,
    normalised_text_trusted: U32,
    kind_count: U32,
    group_count: U32,
    retype_count: U32,
    host_count: U32,
    name_bytes: U32,
}

#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned, Clone, Copy)]
#[repr(C)]
struct KindEntry {
    kind: U16,
    matched_as: U16,
    matched_again_as: U16,
    flags: u8,
    held_starts: u8,
    priority: U32,
    name_start: U32,
    name_length: U32,
    first_group: U32,
    group_count: U32,
    first_retype: U32,
    retype_count: U32,
    offset_action: u8,
    offset_hosts: u8,
    embedded_as: U16,
    starts_before_the_match: U16,
    offset_cap: U16,
    first_host: U32,
    host_count: U32,
    matching_counts: [U64; COUNTED_FIELDS],
}

fn kind_matching(own_bytes: OwnBytes) -> u16 {
    match own_bytes {
        OwnBytes::Matched { as_kind, .. } => code_or_none(as_kind),
        OwnBytes::MatchedByDebarAlone { as_kind } => as_kind.code(),
        OwnBytes::NotMatched => NO_KIND,
    }
}

fn code_or_none(kind: Option<ObjectKind>) -> u16 {
    kind.map_or(NO_KIND, ObjectKind::code)
}

fn kind_or_none(code: u16) -> Result<Option<ObjectKind>, KindsMalformed> {
    if code == NO_KIND {
        return Ok(None);
    }
    ObjectKind::from_code(code)
        .map(Some)
        .ok_or(KindsMalformed::UnknownKind)
}

fn flags_of(description: &KindDescription) -> u8 {
    let rank = description.recognition;
    let mut flags = 0;
    for (set, flag) in [
        (rank.always_replaces, ALWAYS_REPLACES),
        (rank.left_for_the_full_scan, LEFT_FOR_THE_FULL_SCAN),
        (rank.ends_recognition, ENDS_RECOGNITION),
        (rank.found_by == FoundBy::DebarAlone, FOUND_BY_DEBAR_ALONE),
        (description.executable, EXECUTABLE),
    ] {
        if set {
            flags |= flag;
        }
    }
    flags
        | match description.own_bytes {
            OwnBytes::NotMatched => 0,
            OwnBytes::MatchedByDebarAlone { .. } => OWN_BYTES_MATCHED_BY_DEBAR_ALONE,
            OwnBytes::Matched {
                recognising_types: false,
                ..
            } => OWN_BYTES_MATCHED,
            OwnBytes::Matched {
                recognising_types: true,
                ..
            } => OWN_BYTES_MATCHED | RECOGNISES_TYPES_IN_FULL_SCAN,
        }
}

struct EncodedOffsetFinding<'d> {
    action: u8,
    hosts: u8,
    embedded: Option<EmbeddedObject>,
    host_kinds: &'d [ObjectKind],
}

impl<'d> EncodedOffsetFinding<'d> {
    fn of(finding: Option<&'d FoundAtAnOffset>) -> Self {
        let (action, embedded, hosts) = match finding {
            None => (NOT_RECORDED, None, None),
            Some(FoundAtAnOffset::Recorded) => (RECORDED, None, None),
            Some(FoundAtAnOffset::RetypesTheObject { hosts }) => {
                (RETYPES_THE_OBJECT, None, Some(hosts))
            }
            Some(FoundAtAnOffset::Embedded { object, hosts }) => {
                (EMBEDDED, Some(*object), Some(hosts))
            }
        };
        let (hosts, host_kinds): (u8, &[ObjectKind]) = match hosts {
            None | Some(Hosts::Any) => (ANY_HOST, &[]),
            Some(Hosts::OnlyIn(kinds)) => (ONLY_IN_HOSTS, kinds),
            Some(Hosts::NotIn(kinds)) => (NOT_IN_HOSTS, kinds),
        };
        Self {
            action,
            hosts,
            embedded,
            host_kinds,
        }
    }
}

pub fn build(
    kinds: &BTreeMap<ObjectKind, KindDescription>,
    typing: Option<TypingRules>,
    text: Option<TextNormalisation>,
    counts_of_groups: &BTreeMap<SignatureGroup, MatchingCounts>,
) -> Result<Vec<u8>, KindsNotBuilt> {
    let count = |value: usize| u32::try_from(value).map_err(|_| KindsNotBuilt::TooLarge);
    let mut entries = Vec::with_capacity(kinds.len());
    let mut groups: Vec<U32> = Vec::new();
    let mut retypes: Vec<U16> = Vec::new();
    let mut hosts: Vec<U16> = Vec::new();
    let mut names = Vec::new();
    no_kind_found_by_debar_alone_retypes_its_host(kinds)?;
    for (kind, description) in kinds {
        let offset = EncodedOffsetFinding::of(description.found_at_an_offset.as_ref());
        entries.push(KindEntry {
            kind: U16::new(kind.code()),
            matched_as: U16::new(kind_matching(description.own_bytes)),
            matched_again_as: U16::new(code_or_none(description.matched_again_as)),
            flags: flags_of(description),
            held_starts: match offset.embedded.map(|object| object.held_starts) {
                None | Some(HeldStarts::CompletingStartFirst) => COMPLETING_START_FIRST,
                Some(HeldStarts::InTheOrderHeld) => IN_THE_ORDER_HELD,
            },
            priority: U32::new(description.recognition.priority),
            name_start: U32::new(count(names.len())?),
            name_length: U32::new(count(description.format_name.len())?),
            first_group: U32::new(count(groups.len())?),
            group_count: U32::new(count(description.groups.len())?),
            first_retype: U32::new(count(retypes.len())?),
            retype_count: U32::new(count(description.found_in_full_scan_retypes.len())?),
            offset_action: offset.action,
            offset_hosts: offset.hosts,
            embedded_as: U16::new(code_or_none(
                offset.embedded.map(|object| object.scanned_as),
            )),
            starts_before_the_match: U16::new(
                offset
                    .embedded
                    .map_or(0, |object| object.starts_before_the_match),
            ),
            offset_cap: U16::new(match offset.embedded.map(|object| object.recorded) {
                None | Some(OffsetsRecorded::UpToTheTypingRulesCount) => CAPPED_BY_THE_TYPING_RULES,
                Some(OffsetsRecorded::UpToTheFileCount) => CAPPED_BY_THE_FILE_COUNT,
                Some(OffsetsRecorded::OnlyInItsHostsUpToTheFileCountInItsOwnKind) => {
                    ONLY_IN_ITS_HOSTS_CAPPED_BY_THE_FILE_COUNT_IN_ITS_OWN_KIND
                }
            }),
            first_host: U32::new(count(hosts.len())?),
            host_count: U32::new(count(offset.host_kinds.len())?),
            matching_counts: matching_counts_of(description, typing, counts_of_groups),
        });
        names.extend_from_slice(description.format_name.as_bytes());
        groups.extend(description.groups.iter().map(|group| U32::new(group.0)));
        retypes.extend(
            description
                .found_in_full_scan_retypes
                .iter()
                .map(|kind| U16::new(kind.code())),
        );
        hosts.extend(offset.host_kinds.iter().map(|kind| U16::new(kind.code())));
    }
    let retry = typing.and_then(|rules| rules.wide_text_retry);
    let (has_recognition_group, recognition_group) =
        group_or_none(typing.and_then(|rules| rules.recognition_group));
    let (has_recognition_beyond_the_reference, recognition_beyond_the_reference) =
        group_or_none(typing.and_then(|rules| rules.recognition_beyond_the_reference));
    let header = KindsHeader {
        prefix_length: U32::new(typing.map_or(0, |rules| rules.prefix_length)),
        has_recognition_group,
        recognition_group,
        entries_beyond_the_reference: U32::new(
            typing.map_or(0, |rules| rules.entries_beyond_the_reference),
        ),
        has_recognition_beyond_the_reference,
        recognition_beyond_the_reference,
        text_bytes: typing.map_or([0; 32], |rules| rules.text_bytes.0),
        wide_text_found: U16::new(code_or_none(retry.map(|retry| retry.found))),
        wide_text_becomes: U16::new(code_or_none(retry.map(|retry| retry.becomes))),
        wide_text_in_a_marked_encoding_becomes: U16::new(code_or_none(
            retry.and_then(|retry| retry.in_a_marked_encoding_becomes),
        )),
        most_found_at_offsets: U32::new(typing.map_or(0, |rules| rules.most_found_at_offsets)),
        text_normalised_in_pieces_of: U32::new(
            text.map_or(NOT_NORMALISED, |text| text.normalised_in_pieces_of),
        ),
        texts_found_to_be_pages_normalised: U32::new(u32::from(
            text.is_some_and(|text| text.of_texts_found_to_be_pages),
        )),
        normalised_text_trusted: U32::new(
            text.map_or(NormalisedTextTrusted::WithItsTextAlone, |text| text.trusted)
                .code(),
        ),
        kind_count: U32::new(count(entries.len())?),
        group_count: U32::new(count(groups.len())?),
        retype_count: U32::new(count(retypes.len())?),
        host_count: U32::new(count(hosts.len())?),
        name_bytes: U32::new(count(names.len())?),
    };
    let mut bytes = header.as_bytes().to_vec();
    bytes.extend_from_slice(entries.as_bytes());
    bytes.extend_from_slice(groups.as_bytes());
    bytes.extend_from_slice(retypes.as_bytes());
    bytes.extend_from_slice(hosts.as_bytes());
    bytes.extend_from_slice(&names);
    Ok(bytes)
}

fn matching_counts_of(
    description: &KindDescription,
    typing: Option<TypingRules>,
    counts_of_groups: &BTreeMap<SignatureGroup, MatchingCounts>,
) -> [U64; COUNTED_FIELDS] {
    let recognition_groups = typing.into_iter().flat_map(|rules| {
        [
            rules.recognition_group,
            rules.recognition_beyond_the_reference,
        ]
    });
    let selected = description.groups.iter().copied().chain(
        recognition_groups
            .flatten()
            .filter(|group| !description.groups.contains(group)),
    );
    let counts = selected
        .filter_map(|group| counts_of_groups.get(&group).copied())
        .fold(MatchingCounts::default(), MatchingCounts::and);
    let mut fields = counts.fields().map(U64::new);
    std::array::from_fn(|_| fields.next().unwrap_or(U64::new(0)))
}

fn group_or_none(group: Option<SignatureGroup>) -> (U32, U32) {
    (
        U32::new(u32::from(group.is_some())),
        U32::new(group.map_or(0, |group| group.0)),
    )
}

#[derive(Clone, Copy)]
pub struct ObjectKinds<'m> {
    typing: TypingRules,
    text: Option<TextNormalisation>,
    entries: &'m [KindEntry],
    groups: &'m [U32],
    retypes: &'m [U16],
    hosts: &'m [U16],
    names: &'m [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KindView<'m> {
    pub recognition: RecognitionRank,
    pub own_bytes: OwnBytes,
    pub matched_again_as: Option<ObjectKind>,
    pub offset_action: Option<OffsetAction>,
    pub executable: bool,
    matching_counts: &'m [U64; COUNTED_FIELDS],
    groups: &'m [U32],
    retypes: &'m [U16],
    offset_hosts: HostsView<'m>,
    format_name: &'m [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HostsView<'m> {
    Any,
    OnlyIn(&'m [U16]),
    NotIn(&'m [U16]),
}

impl<'m> KindView<'m> {
    pub fn format_name(&self) -> Result<&'m str, KindsMalformed> {
        std::str::from_utf8(self.format_name).map_err(|_| KindsMalformed::Layout)
    }

    #[must_use]
    pub fn matching_counts(&self) -> MatchingCounts {
        MatchingCounts::from_fields(self.matching_counts.iter().map(|field| field.get()))
    }

    pub fn groups(&self) -> impl Iterator<Item = SignatureGroup> + '_ {
        self.groups.iter().map(|group| SignatureGroup(group.get()))
    }

    #[must_use]
    pub fn retypes_when_found_in(&self, kind: ObjectKind) -> bool {
        self.retypes.iter().any(|code| code.get() == kind.code())
    }

    #[must_use]
    pub fn acts_in(&self, host: ObjectKind) -> bool {
        let listed = |kinds: &[U16]| kinds.iter().any(|code| code.get() == host.code());
        match self.offset_hosts {
            HostsView::Any => true,
            HostsView::OnlyIn(kinds) => listed(kinds),
            HostsView::NotIn(kinds) => !listed(kinds),
        }
    }
}

fn span(start: U32, length: U32) -> Result<std::ops::Range<usize>, KindsMalformed> {
    let start = usize::try_from(start.get()).map_err(|_| KindsMalformed::Layout)?;
    let length = usize::try_from(length.get()).map_err(|_| KindsMalformed::Layout)?;
    Ok(start..start.checked_add(length).ok_or(KindsMalformed::Layout)?)
}

impl<'m> ObjectKinds<'m> {
    pub fn read(bytes: &'m [u8]) -> Result<Self, KindsMalformed> {
        let (header, rest) =
            KindsHeader::ref_from_prefix(bytes).map_err(|_| KindsMalformed::Layout)?;
        let length = |value: &U32| usize::try_from(value.get()).map_err(|_| KindsMalformed::Layout);
        let (entries, rest) =
            <[KindEntry]>::ref_from_prefix_with_elems(rest, length(&header.kind_count)?)
                .map_err(|_| KindsMalformed::Layout)?;
        let (groups, rest) =
            <[U32]>::ref_from_prefix_with_elems(rest, length(&header.group_count)?)
                .map_err(|_| KindsMalformed::Layout)?;
        let (retypes, rest) =
            <[U16]>::ref_from_prefix_with_elems(rest, length(&header.retype_count)?)
                .map_err(|_| KindsMalformed::Layout)?;
        let (hosts, names) = <[U16]>::ref_from_prefix_with_elems(rest, length(&header.host_count)?)
            .map_err(|_| KindsMalformed::Layout)?;
        if names.len() != length(&header.name_bytes)? {
            return Err(KindsMalformed::Layout);
        }
        let recognition_group = (header.has_recognition_group.get() != 0)
            .then(|| SignatureGroup(header.recognition_group.get()));
        let recognition_beyond_the_reference = (header.has_recognition_beyond_the_reference.get()
            != 0)
            .then(|| SignatureGroup(header.recognition_beyond_the_reference.get()));
        let wide_text_retry = match (
            kind_or_none(header.wide_text_found.get())?,
            kind_or_none(header.wide_text_becomes.get())?,
            kind_or_none(header.wide_text_in_a_marked_encoding_becomes.get())?,
        ) {
            (Some(found), Some(becomes), in_a_marked_encoding_becomes) => Some(WideTextRetry {
                found,
                becomes,
                in_a_marked_encoding_becomes,
            }),
            _ => None,
        };
        Ok(Self {
            typing: TypingRules {
                prefix_length: header.prefix_length.get(),
                recognition_group,
                entries_beyond_the_reference: header.entries_beyond_the_reference.get(),
                recognition_beyond_the_reference,
                text_bytes: ByteSet(header.text_bytes),
                wide_text_retry,
                most_found_at_offsets: header.most_found_at_offsets.get(),
            },
            text: match header.text_normalised_in_pieces_of.get() {
                NOT_NORMALISED => None,
                normalised_in_pieces_of => Some(TextNormalisation {
                    normalised_in_pieces_of,
                    of_texts_found_to_be_pages: header.texts_found_to_be_pages_normalised.get()
                        != 0,
                    trusted: NormalisedTextTrusted::of_code(header.normalised_text_trusted.get())
                        .ok_or(KindsMalformed::Layout)?,
                }),
            },
            entries,
            groups,
            retypes,
            hosts,
            names,
        })
    }

    #[must_use]
    pub fn typing_rules(&self) -> TypingRules {
        self.typing
    }

    #[must_use]
    pub const fn text_normalisation(&self) -> Option<TextNormalisation> {
        self.text
    }

    pub fn describe(&self, kind: ObjectKind) -> Result<Option<KindView<'m>>, KindsMalformed> {
        let Ok(index) = self
            .entries
            .binary_search_by_key(&kind.code(), |entry| entry.kind.get())
        else {
            return Ok(None);
        };
        let entry = self.entries.get(index).ok_or(KindsMalformed::Layout)?;
        let format_name = self
            .names
            .get(span(entry.name_start, entry.name_length)?)
            .ok_or(KindsMalformed::Layout)?;
        let groups = self
            .groups
            .get(span(entry.first_group, entry.group_count)?)
            .ok_or(KindsMalformed::Layout)?;
        let retypes = self
            .retypes
            .get(span(entry.first_retype, entry.retype_count)?)
            .ok_or(KindsMalformed::Layout)?;
        let host_kinds = self
            .hosts
            .get(span(entry.first_host, entry.host_count)?)
            .ok_or(KindsMalformed::Layout)?;
        let offset_hosts = match entry.offset_hosts {
            ANY_HOST => HostsView::Any,
            ONLY_IN_HOSTS => HostsView::OnlyIn(host_kinds),
            NOT_IN_HOSTS => HostsView::NotIn(host_kinds),
            _ => return Err(KindsMalformed::Layout),
        };
        let offset_action = match entry.offset_action {
            NOT_RECORDED => None,
            RECORDED => Some(OffsetAction::Recorded),
            RETYPES_THE_OBJECT => Some(OffsetAction::RetypesTheObject),
            EMBEDDED => Some(OffsetAction::Embedded(EmbeddedObject {
                scanned_as: kind_or_none(entry.embedded_as.get())?.ok_or(KindsMalformed::Layout)?,
                starts_before_the_match: entry.starts_before_the_match.get(),
                recorded: match entry.offset_cap.get() {
                    CAPPED_BY_THE_TYPING_RULES => OffsetsRecorded::UpToTheTypingRulesCount,
                    CAPPED_BY_THE_FILE_COUNT => OffsetsRecorded::UpToTheFileCount,
                    ONLY_IN_ITS_HOSTS_CAPPED_BY_THE_FILE_COUNT_IN_ITS_OWN_KIND => {
                        OffsetsRecorded::OnlyInItsHostsUpToTheFileCountInItsOwnKind
                    }
                    _ => return Err(KindsMalformed::Layout),
                },
                held_starts: match entry.held_starts {
                    COMPLETING_START_FIRST => HeldStarts::CompletingStartFirst,
                    IN_THE_ORDER_HELD => HeldStarts::InTheOrderHeld,
                    _ => return Err(KindsMalformed::Layout),
                },
            })),
            _ => return Err(KindsMalformed::Layout),
        };
        let flag = |flag: u8| entry.flags & flag != 0;
        let found_by = if flag(FOUND_BY_DEBAR_ALONE) {
            FoundBy::DebarAlone
        } else {
            FoundBy::TheReference
        };
        if !acts_as_found_by(found_by, offset_action.map(OffsetAction::kind)) {
            return Err(KindsMalformed::FoundByDebarAloneButRetypingItsHost);
        }
        let as_kind = kind_or_none(entry.matched_as.get())?;
        let own_bytes = match (
            flag(OWN_BYTES_MATCHED),
            flag(OWN_BYTES_MATCHED_BY_DEBAR_ALONE),
            as_kind,
        ) {
            (false, false, _) => OwnBytes::NotMatched,
            (true, false, as_kind) => OwnBytes::Matched {
                as_kind,
                recognising_types: flag(RECOGNISES_TYPES_IN_FULL_SCAN),
            },
            (false, true, Some(as_kind)) => OwnBytes::MatchedByDebarAlone { as_kind },
            (false, true, None) | (true, true, _) => return Err(KindsMalformed::Layout),
        };
        Ok(Some(KindView {
            recognition: RecognitionRank {
                priority: entry.priority.get(),
                always_replaces: flag(ALWAYS_REPLACES),
                left_for_the_full_scan: flag(LEFT_FOR_THE_FULL_SCAN),
                ends_recognition: flag(ENDS_RECOGNITION),
                found_by,
            },
            own_bytes,
            matched_again_as: kind_or_none(entry.matched_again_as.get())?,
            offset_action,
            executable: flag(EXECUTABLE),
            matching_counts: &entry.matching_counts,
            groups,
            retypes,
            offset_hosts,
            format_name,
        }))
    }

    pub fn described(&self) -> impl Iterator<Item = Result<ObjectKind, KindsMalformed>> + 'm {
        self.entries
            .iter()
            .map(|entry| ObjectKind::from_code(entry.kind.get()).ok_or(KindsMalformed::UnknownKind))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OffsetActionKind {
    Recorded,
    RetypesTheObject,
    Embedded,
}

fn no_kind_found_by_debar_alone_retypes_its_host(
    kinds: &BTreeMap<ObjectKind, KindDescription>,
) -> Result<(), KindsNotBuilt> {
    for (kind, description) in kinds {
        if !acts_as_found_by(
            description.recognition.found_by,
            description
                .found_at_an_offset
                .as_ref()
                .map(offset_action_of),
        ) {
            return Err(KindsNotBuilt::FoundByDebarAloneButRetypingItsHost(*kind));
        }
    }
    Ok(())
}

const fn offset_action_of(found: &FoundAtAnOffset) -> OffsetActionKind {
    match found {
        FoundAtAnOffset::Recorded => OffsetActionKind::Recorded,
        FoundAtAnOffset::RetypesTheObject { .. } => OffsetActionKind::RetypesTheObject,
        FoundAtAnOffset::Embedded { .. } => OffsetActionKind::Embedded,
    }
}

const fn acts_as_found_by(found_by: FoundBy, action: Option<OffsetActionKind>) -> bool {
    match (found_by, action) {
        (FoundBy::TheReference, _)
        | (
            FoundBy::DebarAlone,
            None | Some(OffsetActionKind::Embedded | OffsetActionKind::Recorded),
        ) => true,
        (FoundBy::DebarAlone, Some(OffsetActionKind::RetypesTheObject)) => false,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::arithmetic_side_effects)]

    use std::collections::BTreeMap;

    use super::{
        FOUND_BY_DEBAR_ALONE, FoundAtAnOffset, FoundBy, Hosts, KindDescription, KindsHeader,
        KindsMalformed, KindsNotBuilt, NormalisedTextTrusted, OWN_BYTES_MATCHED, ObjectKind,
        ObjectKinds, OwnBytes, RecognitionRank, TextNormalisation, build,
    };

    const FLAGS_IN_AN_ENTRY_AT: usize = 6;

    fn retyping_kind(found_by: FoundBy) -> BTreeMap<ObjectKind, KindDescription> {
        BTreeMap::from([(
            ObjectKind::AppleDiskImage,
            KindDescription {
                format_name: "Retyping".to_owned(),
                groups: Vec::new(),
                recognition: RecognitionRank {
                    found_by,
                    ..RecognitionRank::default()
                },
                own_bytes: OwnBytes::NotMatched,
                matched_again_as: None,
                found_in_full_scan_retypes: Vec::new(),
                found_at_an_offset: Some(FoundAtAnOffset::RetypesTheObject { hosts: Hosts::Any }),
                executable: false,
            },
        )])
    }

    fn kind_only_debar_matches_as(as_kind: ObjectKind) -> Vec<u8> {
        let mut kinds = retyping_kind(FoundBy::TheReference);
        for description in kinds.values_mut() {
            description.own_bytes = OwnBytes::MatchedByDebarAlone { as_kind };
        }
        build(&kinds, None, None, &BTreeMap::new()).unwrap()
    }

    #[test]
    fn a_kind_only_debar_matches_is_read_back_with_the_kind_it_is_matched_as() {
        let bytes = kind_only_debar_matches_as(ObjectKind::Other);

        let kinds = ObjectKinds::read(&bytes).unwrap();
        let described = kinds.describe(ObjectKind::AppleDiskImage).unwrap().unwrap();

        assert_eq!(
            described.own_bytes,
            OwnBytes::MatchedByDebarAlone {
                as_kind: ObjectKind::Other
            }
        );
    }

    #[test]
    fn a_kind_matched_by_debar_alone_and_by_the_reference_too_is_refused_when_read() {
        let mut bytes = kind_only_debar_matches_as(ObjectKind::Other);
        let flags_at = std::mem::size_of::<KindsHeader>() + FLAGS_IN_AN_ENTRY_AT;
        bytes[flags_at] |= OWN_BYTES_MATCHED;

        let kinds = ObjectKinds::read(&bytes).unwrap();

        assert!(matches!(
            kinds.describe(ObjectKind::AppleDiskImage),
            Err(KindsMalformed::Layout)
        ));
    }

    #[test]
    fn an_image_that_states_no_known_trust_of_a_normalised_text_is_refused_when_read() {
        const NONE_KNOWN: u8 = 9;
        let text = TextNormalisation {
            normalised_in_pieces_of: 4096,
            of_texts_found_to_be_pages: true,
            trusted: NormalisedTextTrusted::ByItsOwnHashToo,
        };
        let mut bytes = build(&BTreeMap::new(), None, Some(text), &BTreeMap::new()).unwrap();
        assert_eq!(
            ObjectKinds::read(&bytes).unwrap().text_normalisation(),
            Some(text)
        );

        bytes[std::mem::offset_of!(KindsHeader, normalised_text_trusted)] = NONE_KNOWN;

        assert!(matches!(
            ObjectKinds::read(&bytes),
            Err(KindsMalformed::Layout)
        ));
    }

    #[test]
    fn a_kind_found_by_debar_alone_that_would_retype_its_host_is_not_built() {
        assert_eq!(
            build(
                &retyping_kind(FoundBy::DebarAlone),
                None,
                None,
                &BTreeMap::new()
            ),
            Err(KindsNotBuilt::FoundByDebarAloneButRetypingItsHost(
                ObjectKind::AppleDiskImage
            ))
        );
    }

    #[test]
    fn a_kind_found_by_debar_alone_that_would_retype_its_host_is_refused_when_read() {
        let mut bytes = build(
            &retyping_kind(FoundBy::TheReference),
            None,
            None,
            &BTreeMap::new(),
        )
        .unwrap();
        let flags_at = std::mem::size_of::<KindsHeader>() + FLAGS_IN_AN_ENTRY_AT;
        bytes[flags_at] |= FOUND_BY_DEBAR_ALONE;

        let kinds = ObjectKinds::read(&bytes).unwrap();

        assert!(matches!(
            kinds.describe(ObjectKind::AppleDiskImage),
            Err(KindsMalformed::FoundByDebarAloneButRetypingItsHost)
        ));
    }
}
