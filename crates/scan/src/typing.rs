use std::borrow::Cow;
use std::fmt;

use debar_formats::narrowed_unit;
use debar_image::{
    ByteSet, FoundBy, Image, ImageError, KindsMalformed, MagicMalformed, MagicTable, ObjectKind,
    ObjectKinds, TypingRules,
};
use debar_matching::{
    BacktrackingBound, GroupSelection, MatchingBounds, ObjectContext, PatternRequest,
    PatternScanError, PatternSettings, TypeFindsHeld, TypeFound, UnwantedCategories, WorkMeter,
    scan_object_within,
};

use crate::marked_encoding::MarkedEncoding;

const NOT_RETYPED_WHEN_TAKEN_FROM: [(ObjectKind, ObjectKind); 1] =
    [(ObjectKind::AutoIt, ObjectKind::Html)];
const LITTLE_ENDIAN_MARK: [u8; 2] = [0xff, 0xfe];
const BIG_ENDIAN_MARK: [u8; 2] = [0xfe, 0xff];
const NOT_A_CHARACTER: u16 = 0xfffe;
const NARROW_CHARACTERS: u16 = 128;
const KINDS_READ_FOR_PATTERNS: [ObjectKind; 5] = [
    ObjectKind::Text,
    ObjectKind::TextUtf8,
    ObjectKind::TextUtf16LittleEndian,
    ObjectKind::TextUtf16BigEndian,
    ObjectKind::BinaryData,
];

#[derive(Debug)]
pub enum TypingError {
    Image(ImageError),
    Kinds(KindsMalformed),
    Magic(MagicMalformed),
    Patterns(PatternScanError),
    NoKinds,
}

impl fmt::Display for TypingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Image(error) => write!(formatter, "{error}"),
            Self::Kinds(error) => write!(formatter, "the object kinds are malformed: {error:?}"),
            Self::Magic(error) => write!(formatter, "the type magic is malformed: {error:?}"),
            Self::Patterns(error) => write!(formatter, "{error}"),
            Self::NoKinds => write!(formatter, "the image does not describe any object kind"),
        }
    }
}

impl std::error::Error for TypingError {}

impl From<ImageError> for TypingError {
    fn from(error: ImageError) -> Self {
        Self::Image(error)
    }
}

impl From<PatternScanError> for TypingError {
    fn from(error: PatternScanError) -> Self {
        Self::Patterns(error)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypedFromFirstBytes {
    pub kind: ObjectKind,
    pub backtracking_bounds_reached: Vec<BacktrackingBound>,
    pub type_finds: TypeFindsHeld,
}

#[inline(never)]
pub fn kind_from_first_bytes(
    image: &Image<'_>,
    object: &[u8],
    bounds: &MatchingBounds,
    work: &WorkMeter,
) -> Result<TypedFromFirstBytes, TypingError> {
    kind_from_first_bytes_and_structure(image, object, bounds, work, &|_| None)
}

pub(crate) fn kind_from_first_bytes_and_structure(
    image: &Image<'_>,
    object: &[u8],
    bounds: &MatchingBounds,
    work: &WorkMeter,
    kind_in_binary_data: &dyn Fn(&[u8]) -> Option<ObjectKind>,
) -> Result<TypedFromFirstBytes, TypingError> {
    let mut recognition = Recognition {
        image,
        bounds,
        work: work.clone(),
        bounds_reached: Vec::new(),
        type_finds: TypeFindsHeld::default(),
    };
    let kind = recognition.kind_of(object, kind_in_binary_data)?;
    let mut backtracking_bounds_reached = recognition.bounds_reached;
    backtracking_bounds_reached.sort_unstable();
    backtracking_bounds_reached.dedup();
    Ok(TypedFromFirstBytes {
        kind,
        backtracking_bounds_reached,
        type_finds: recognition.type_finds,
    })
}

struct Recognition<'i, 'm, 'b> {
    image: &'i Image<'m>,
    bounds: &'b MatchingBounds,
    work: WorkMeter,
    bounds_reached: Vec<BacktrackingBound>,
    type_finds: TypeFindsHeld,
}

impl Recognition<'_, '_, '_> {
    fn kind_of(
        &mut self,
        object: &[u8],
        kind_in_binary_data: &dyn Fn(&[u8]) -> Option<ObjectKind>,
    ) -> Result<ObjectKind, TypingError> {
        let kinds = self.image.object_kinds()?.ok_or(TypingError::NoKinds)?;
        let rules = kinds.typing_rules();
        let prefix_length = usize::try_from(rules.prefix_length).unwrap_or(usize::MAX);
        let first_bytes = object.get(..prefix_length).unwrap_or(object);
        let magic_kind = match self.image.type_magic()? {
            Some(magic) => magic
                .first_match(MagicTable::Files, first_bytes)
                .map_err(TypingError::Magic)?,
            None => None,
        };
        let text_kind = match magic_kind {
            Some(kind) if !KINDS_READ_FOR_PATTERNS.contains(&kind) => return Ok(kind),
            Some(kind) => kind,
            None => text_kind(first_bytes, &rules.text_bytes),
        };
        if text_kind == ObjectKind::BinaryData
            && let Some(kind) = kind_in_binary_data(first_bytes)
        {
            return Ok(kind);
        }
        if let Some(found) = self.recognised_in(&kinds, first_bytes, text_kind)? {
            return Ok(found);
        }
        Ok(self
            .wide_text_kind(&kinds, &rules, first_bytes)?
            .unwrap_or(text_kind))
    }

    fn wide_text_kind(
        &mut self,
        kinds: &ObjectKinds<'_>,
        rules: &TypingRules,
        first_bytes: &[u8],
    ) -> Result<Option<ObjectKind>, TypingError> {
        let Some(retry) = rules.wide_text_retry else {
            return Ok(None);
        };
        let narrowed: Vec<u8> = first_bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|unit| narrowed_unit(u16::from_le_bytes(*unit)))
            .collect();
        let found = self.recognition_winner(kinds, &narrowed, ObjectKind::Text)?;
        if found == Some(retry.found) {
            return Ok(Some(retry.becomes));
        }
        let Some(becomes) = retry.in_a_marked_encoding_becomes else {
            return Ok(None);
        };
        let Some(encoding) = MarkedEncoding::shown_by(first_bytes) else {
            return Ok(None);
        };
        let narrowed = encoding.narrowed(first_bytes);
        let found = self.recognition_winner(kinds, &narrowed, ObjectKind::Untyped)?;
        Ok((found == Some(retry.found)).then_some(becomes))
    }

    fn recognised_in(
        &mut self,
        kinds: &ObjectKinds<'_>,
        first_bytes: &[u8],
        current: ObjectKind,
    ) -> Result<Option<ObjectKind>, TypingError> {
        let Some(winner) = self.recognition_winner(kinds, first_bytes, current)? else {
            return Ok(None);
        };
        let left_for_the_full_scan = kinds
            .describe(winner)
            .map_err(TypingError::Kinds)?
            .is_some_and(|description| description.recognition.left_for_the_full_scan);
        Ok((!left_for_the_full_scan).then_some(winner))
    }

    fn recognition_winner(
        &mut self,
        kinds: &ObjectKinds<'_>,
        bytes: &[u8],
        current: ObjectKind,
    ) -> Result<Option<ObjectKind>, TypingError> {
        if kinds.typing_rules().recognition_group.is_none() {
            return Ok(None);
        }
        let first_offsets =
            self.types_found_in(bytes, GroupSelection::TypeRecognitionOnly(current))?;
        if !holds_a_kind_that_always_replaces(kinds, &first_offsets)? {
            return winning_kind(kinds, &first_offsets);
        }
        let every_offset =
            self.types_found_in(bytes, GroupSelection::TypeRecognitionAtEveryOffset(current))?;
        winning_kind(kinds, &every_offset)
    }

    fn types_found_in(
        &mut self,
        bytes: &[u8],
        selection: GroupSelection,
    ) -> Result<Vec<TypeFound>, TypingError> {
        let request = PatternRequest {
            selection,
            settings: PatternSettings {
                bounds: self.bounds,
                potentially_unwanted: false,
                unwanted_categories: UnwantedCategories::Every,
                every_match: true,
                largest_object_for_regular_expressions: None,
                most_files: None,
                most_extra_files: None,
                most_held_for_finds: Some(0),
            },
            object_length: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            context: ObjectContext::TOP_LEVEL,
            image_fuzzy_hash: None,
        };
        let outcomes = scan_object_within(self.image, request, || Ok(None), bytes, &mut self.work)?;
        self.bounds_reached
            .extend(outcomes.backtracking_bounds_reached);
        self.type_finds.bound_reached |= outcomes.type_finds.bound_reached;
        self.type_finds.left_out |= outcomes.type_finds.left_out;
        self.type_finds.extra_files_reached |= outcomes.type_finds.extra_files_reached;
        let mut types_found = outcomes.types_found;
        put_in_the_order_recognised(&mut types_found);
        Ok(types_found)
    }
}

#[inline(never)]
pub fn kind_after_full_scan(
    image: &Image<'_>,
    kind: ObjectKind,
    taken_from: Option<ObjectKind>,
    types_found: &[TypeFound],
) -> Result<ObjectKind, TypingError> {
    let kinds = image.object_kinds()?.ok_or(TypingError::NoKinds)?;
    let Some(winner) = winning_kind(&kinds, &in_the_order_recognised(types_found))? else {
        return Ok(kind);
    };
    if taken_from.is_some_and(|holder| NOT_RETYPED_WHEN_TAKEN_FROM.contains(&(holder, winner))) {
        return Ok(kind);
    }
    let retypes = kinds
        .describe(winner)
        .map_err(TypingError::Kinds)?
        .is_some_and(|description| description.retypes_when_found_in(kind));
    Ok(if retypes { winner } else { kind })
}

pub(crate) fn its_holder_decides_the_kind_after_full_scan(
    image: &Image<'_>,
    kind: ObjectKind,
    types_found: &[TypeFound],
) -> Result<bool, TypingError> {
    if types_found.is_empty() {
        return Ok(false);
    }
    let held_by_nothing = kind_after_full_scan(image, kind, None, types_found)?;
    for (holder, _) in NOT_RETYPED_WHEN_TAKEN_FROM {
        if kind_after_full_scan(image, kind, Some(holder), types_found)? != held_by_nothing {
            return Ok(true);
        }
    }
    Ok(false)
}

fn text_kind(first_bytes: &[u8], text_bytes: &ByteSet) -> ObjectKind {
    if first_bytes.iter().all(|byte| text_bytes.contains(*byte)) {
        return ObjectKind::Text;
    }
    wide_text(first_bytes, text_bytes).unwrap_or(ObjectKind::BinaryData)
}

fn wide_text(first_bytes: &[u8], text_bytes: &ByteSet) -> Option<ObjectKind> {
    if first_bytes.len() < 2 {
        return None;
    }
    let mark = first_bytes.get(..2)?;
    let little_endian = mark == LITTLE_ENDIAN_MARK;
    let marked = little_endian || mark == BIG_ENDIAN_MARK;
    let mut unexpected = 0usize;
    for [first, second] in first_bytes.get(2..)?.as_chunks::<2>().0 {
        let character = if little_endian {
            u16::from_le_bytes([*first, *second])
        } else {
            u16::from_be_bytes([*first, *second])
        };
        if character == NOT_A_CHARACTER {
            return None;
        }
        let narrow_but_not_text = character < NARROW_CHARACTERS
            && u8::try_from(character).is_ok_and(|byte| !text_bytes.contains(byte));
        if narrow_but_not_text {
            if !marked {
                return None;
            }
            unexpected = unexpected.saturating_add(1);
        }
    }
    if marked && unexpected >= first_bytes.len() / 2 {
        return None;
    }
    Some(if little_endian {
        ObjectKind::TextUtf16LittleEndian
    } else {
        ObjectKind::TextUtf16BigEndian
    })
}

fn in_the_order_recognised(types_found: &[TypeFound]) -> Cow<'_, [TypeFound]> {
    if types_found.is_sorted_by_key(|found| found.recognised_at) {
        return Cow::Borrowed(types_found);
    }
    let mut ordered = types_found.to_vec();
    put_in_the_order_recognised(&mut ordered);
    Cow::Owned(ordered)
}

fn put_in_the_order_recognised(types_found: &mut [TypeFound]) {
    if !types_found.is_sorted_by_key(|found| found.recognised_at) {
        types_found.sort_by_key(|found| found.recognised_at);
    }
}

fn holds_a_kind_that_always_replaces(
    kinds: &ObjectKinds<'_>,
    types_found: &[TypeFound],
) -> Result<bool, TypingError> {
    for found in types_found {
        let always_replaces = kinds
            .describe(found.kind)
            .map_err(TypingError::Kinds)?
            .is_some_and(|description| description.recognition.always_replaces);
        if always_replaces {
            return Ok(true);
        }
    }
    Ok(false)
}

fn winning_kind(
    kinds: &ObjectKinds<'_>,
    types_found: &[TypeFound],
) -> Result<Option<ObjectKind>, TypingError> {
    let mut winner: Option<(ObjectKind, u32)> = None;
    for found in types_found {
        let Some(description) = kinds.describe(found.kind).map_err(TypingError::Kinds)? else {
            continue;
        };
        let rank = description.recognition;
        if rank.found_by == FoundBy::DebarAlone {
            continue;
        }
        if rank.ends_recognition {
            return Ok(Some(found.kind));
        }
        if rank.replaces(winner.map(|(_, priority)| priority)) {
            winner = Some((found.kind, rank.priority));
        }
    }
    Ok(winner.map(|(kind, _)| kind))
}
