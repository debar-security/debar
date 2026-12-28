use std::fmt;

use debar_image::{Category, ExecutableAnchor, Indicator, MacroGroup, Pattern, Placement};

use crate::body_pattern::{
    ByteWidth, MalformedBody, ReadBody, ShortestPlainBody, WrittenWith, read_body,
    read_subsignature_body,
};
use crate::ignore_list::IgnoreList;
use crate::macro_subsignatures::macro_group;
use crate::name_classes::indicator_named;
use crate::numbers::{outside_the_functionality_level, scanned_number, whole_number};

const FIELD_SEPARATOR: u8 = b':';
const FEWEST_FIELDS: usize = 4;
const MOST_FIELDS: usize = 6;
const COMMENT_MARK: u8 = b'#';
const NAME_END: u8 = b'=';
const NAME_TRAILER: &[u8] = b" (Clam)";
const ANY_TARGET: &[u8] = b"*";
const TARGET_COUNT: u32 = 15;
const GENERIC_TARGET: u32 = 0;
const TARGETS_WITH_EXECUTABLE_OFFSETS: [u32; 3] = [1, 6, 9];
const ANYWHERE: &[u8] = b"*";
const BEFORE_END: &[u8] = b"EOF-";
const LONGEST_OFFSET: usize = 64;
const MACRO_MARK: u8 = b'$';
const SHIFT_MARK: u8 = b',';
const OFFSET_STANDING_FOR_ANYWHERE: u32 = u32::MAX;
const EXECUTABLE_OFFSET_PREFIXES: [&[u8]; 2] = [b"EP+", b"EP-"];
const LARGEST_OBJECT_WITH_WHOLE_SECTION_PLACEMENT: u32 = 262_144;
const PORTABLE_EXECUTABLE_TARGET: u32 = 1;
const AFTER_ENTRY_POINT: &[u8] = b"EP+";
const BEFORE_ENTRY_POINT: &[u8] = b"EP-";
const LAST_SECTION: &[u8] = b"SL+";
const WHOLE_SECTION: &[u8] = b"SE";
const SECTION: &[u8] = b"S";
const SECTION_DISTANCE_MARK: u8 = b'+';
const VERSION_INFO: &[u8] = b"VI";
const LONGEST_LINE: usize = 8190;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MalformedExtendedLine {
    TooLong,
    TooFewFields,
    TooManyFields,
    EmptyName,
    LevelNotDigits,
    NoEqualsSign,
    TargetNotANumber,
    OffsetTooLong,
    OffsetMalformed,
    ExecutableOffsetOnTarget { target: u32 },
    Body(MalformedBody),
}

impl fmt::Display for MalformedExtendedLine {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong => write!(formatter, "longer than {LONGEST_LINE} characters"),
            Self::TooFewFields => write!(formatter, "fewer than four fields"),
            Self::TooManyFields => write!(formatter, "more than six fields"),
            Self::EmptyName => write!(formatter, "the signature name is empty"),
            Self::LevelNotDigits => {
                write!(formatter, "a functionality level is not a decimal number")
            }
            Self::NoEqualsSign => {
                write!(formatter, "no = stands between a name and a body")
            }
            Self::TargetNotANumber => write!(formatter, "the target is not * or a decimal number"),
            Self::OffsetTooLong => write!(formatter, "the offset is longer than 64 characters"),
            Self::OffsetMalformed => write!(formatter, "the offset is malformed"),
            Self::ExecutableOffsetOnTarget { target } => write!(
                formatter,
                "an offset in an executable is not allowed for target {target}"
            ),
            Self::Body(reason) => write!(formatter, "{reason}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadExtendedLine<'a> {
    Comment,
    Ignored,
    OutsideFunctionalityLevel,
    TargetNotLoaded,
    BodyNotRead,
    NeverReports(LoadedBody),
    SeenByMacros(BodySeenByMacros),
    Signature(ExtendedSignature<'a>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadedBody {
    pub target: u32,
    pub category: Category,
    pub placement: Placement,
    pub longest_part: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BodySeenByMacros {
    pub target: u32,
    pub group: MacroGroup,
    pub category: Category,
    pub pattern: Pattern,
    pub longest_part: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtendedSignature<'a> {
    pub target: u32,
    pub name: &'a str,
    pub indicator: Indicator,
    pub category: Category,
    pub placement: Placement,
    pub pattern: Pattern,
    pub plain_bytes: bool,
    pub longest_part: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Offset {
    Placed(Placement),
    SeenByMacros(MacroGroup),
}

pub fn read_line<'a>(
    category: Category,
    line_without_ending: &'a [u8],
    ignored: &IgnoreList,
) -> Result<ReadExtendedLine<'a>, MalformedExtendedLine> {
    if line_without_ending.len() > LONGEST_LINE {
        return Err(MalformedExtendedLine::TooLong);
    }
    if line_without_ending.first() == Some(&COMMENT_MARK) {
        return Ok(ReadExtendedLine::Comment);
    }
    let fields: Vec<&[u8]> = line_without_ending
        .split(|byte| *byte == FIELD_SEPARATOR)
        .collect();
    if fields.len() < FEWEST_FIELDS {
        return Err(MalformedExtendedLine::TooFewFields);
    }
    if fields.len() > MOST_FIELDS {
        return Err(MalformedExtendedLine::TooManyFields);
    }
    let [
        name_field,
        target_field,
        offset_field,
        body_field,
        levels @ ..,
    ] = fields.as_slice()
    else {
        return Err(MalformedExtendedLine::TooFewFields);
    };
    if ignored.ignores(name_field, line_without_ending) {
        return Ok(ReadExtendedLine::Ignored);
    }
    if outside_functionality_level(levels)? {
        return Ok(ReadExtendedLine::OutsideFunctionalityLevel);
    }
    let target = read_target(target_field)?;
    if target >= TARGET_COUNT {
        return Ok(ReadExtendedLine::TargetNotLoaded);
    }
    signature_of(category, name_field, target, offset_field, body_field)
}

pub fn read_basic_line<'a>(
    line_without_ending: &'a [u8],
    ignored: &IgnoreList,
) -> Result<ReadExtendedLine<'a>, MalformedExtendedLine> {
    if line_without_ending.len() > LONGEST_LINE {
        return Err(MalformedExtendedLine::TooLong);
    }
    if line_without_ending.first() == Some(&COMMENT_MARK) {
        return Ok(ReadExtendedLine::Comment);
    }
    let mut halves = line_without_ending.splitn(2, |byte| *byte == NAME_END);
    let (Some(name), Some(body)) = (halves.next(), halves.next()) else {
        return Err(MalformedExtendedLine::NoEqualsSign);
    };
    if ignored.ignores(name, line_without_ending) {
        return Ok(ReadExtendedLine::Ignored);
    }
    if body.first() == Some(&NAME_END) {
        return Ok(ReadExtendedLine::BodyNotRead);
    }
    signature_of(Category::Malware, name, GENERIC_TARGET, ANYWHERE, body)
}

fn signature_of<'a>(
    category: Category,
    name_field: &'a [u8],
    target: u32,
    offset_field: &[u8],
    body_field: &[u8],
) -> Result<ReadExtendedLine<'a>, MalformedExtendedLine> {
    let name_field = without_trailer(name_field);
    if name_field.is_empty() {
        return Err(MalformedExtendedLine::EmptyName);
    }
    let name = std::str::from_utf8(name_field).ok();
    let offset = read_offset(offset_field, target)?;
    let body = match offset {
        Offset::SeenByMacros(_) => read_subsignature_body(
            body_field,
            ByteWidth::Narrow,
            target,
            WrittenWith::NoModifiers,
        ),
        Offset::Placed(_) => read_body(
            body_field,
            target,
            shortest_plain_body(target, offset_field),
        ),
    }
    .map_err(MalformedExtendedLine::Body)?;
    let ReadBody {
        pattern,
        plain_bytes,
        longest_part,
    } = body;
    let offset = match offset {
        Offset::SeenByMacros(group) => {
            return Ok(ReadExtendedLine::SeenByMacros(BodySeenByMacros {
                target,
                group,
                category,
                pattern,
                longest_part,
            }));
        }
        Offset::Placed(placement) => placement,
    };
    let Some(name) = name else {
        return Ok(ReadExtendedLine::NeverReports(LoadedBody {
            target,
            category,
            placement: offset,
            longest_part,
        }));
    };
    let placement = match offset {
        Placement::InExecutable {
            anchor:
                ExecutableAnchor::WholeSection {
                    section,
                    start_only_from_length: None,
                },
            shift: 0,
        } if target == PORTABLE_EXECUTABLE_TARGET
            && plain_bytes
            && !offset_field.contains(&SHIFT_MARK) =>
        {
            Placement::InExecutable {
                anchor: ExecutableAnchor::WholeSection {
                    section,
                    start_only_from_length: Some(LARGEST_OBJECT_WITH_WHOLE_SECTION_PLACEMENT),
                },
                shift: 0,
            }
        }
        placement => placement,
    };
    Ok(ReadExtendedLine::Signature(ExtendedSignature {
        target,
        name,
        indicator: indicator_named(name),
        category,
        placement,
        pattern,
        plain_bytes,
        longest_part,
    }))
}

fn shortest_plain_body(target: u32, offset_field: &[u8]) -> ShortestPlainBody {
    let placed_at_one_position = || {
        offset_field != ANYWHERE
            && !offset_field.contains(&SHIFT_MARK)
            && !offset_field.starts_with(VERSION_INFO)
    };
    match target {
        GENERIC_TARGET => ShortestPlainBody::OfThreeBytes,
        PORTABLE_EXECUTABLE_TARGET if placed_at_one_position() => ShortestPlainBody::OfThreeBytes,
        _ => ShortestPlainBody::OfTwoBytes,
    }
}

fn outside_functionality_level(levels: &[&[u8]]) -> Result<bool, MalformedExtendedLine> {
    let level = |field: Option<&&[u8]>| {
        field
            .map(|field| whole_number(field).ok_or(MalformedExtendedLine::LevelNotDigits))
            .transpose()
    };
    let lowest = level(levels.first())?;
    Ok(outside_the_functionality_level(lowest, None)
        || outside_the_functionality_level(None, level(levels.get(1))?))
}

fn read_target(field: &[u8]) -> Result<u32, MalformedExtendedLine> {
    if field == ANY_TARGET {
        return Ok(GENERIC_TARGET);
    }
    whole_number(field).ok_or(MalformedExtendedLine::TargetNotANumber)
}

pub fn read_offset(field: &[u8], target: u32) -> Result<Offset, MalformedExtendedLine> {
    if field.len() > LONGEST_OFFSET {
        return Err(MalformedExtendedLine::OffsetTooLong);
    }
    if field == ANYWHERE {
        return Ok(Offset::Placed(Placement::Anywhere));
    }
    if is_executable_offset(field) {
        return if TARGETS_WITH_EXECUTABLE_OFFSETS.contains(&target) {
            read_executable_offset(field).map(Offset::Placed)
        } else {
            Err(MalformedExtendedLine::ExecutableOffsetOnTarget { target })
        };
    }
    let (position, shift) = split_shift(field)?;
    if position.contains(&MACRO_MARK) {
        return position
            .strip_prefix(&[MACRO_MARK])
            .and_then(scanned_number)
            .and_then(|(group, _ignored_by_the_format)| macro_group(group))
            .map(Offset::SeenByMacros)
            .ok_or(MalformedExtendedLine::OffsetMalformed);
    }
    if let Some(distance) = position.strip_prefix(BEFORE_END) {
        let distance = offset_number(distance)?;
        return Ok(Offset::Placed(
            if TARGETS_WITH_EXECUTABLE_OFFSETS.contains(&target) {
                Placement::InExecutable {
                    anchor: ExecutableAnchor::BeforeEnd { distance },
                    shift,
                }
            } else {
                Placement::BeforeEnd { distance, shift }
            },
        ));
    }
    Ok(Offset::Placed(match offset_number(position)? {
        OFFSET_STANDING_FOR_ANYWHERE => Placement::Anywhere,
        distance => Placement::FromStart { distance, shift },
    }))
}

fn split_shift(field: &[u8]) -> Result<(&[u8], u32), MalformedExtendedLine> {
    match field.iter().position(|byte| *byte == SHIFT_MARK) {
        Some(comma) => Ok((
            field.get(..comma).unwrap_or_default(),
            offset_number(field.get(comma.saturating_add(1)..).unwrap_or_default())?,
        )),
        None => Ok((field, 0)),
    }
}

fn offset_number(digits: &[u8]) -> Result<u32, MalformedExtendedLine> {
    whole_number(digits).ok_or(MalformedExtendedLine::OffsetMalformed)
}

fn read_executable_offset(field: &[u8]) -> Result<Placement, MalformedExtendedLine> {
    let (position, shift) = split_shift(field)?;
    if position.starts_with(VERSION_INFO) {
        return Ok(Placement::InExecutable {
            anchor: ExecutableAnchor::VersionInformation,
            shift: 0,
        });
    }
    let anchor = if let Some(distance) = position.strip_prefix(AFTER_ENTRY_POINT) {
        ExecutableAnchor::AfterEntryPoint {
            distance: offset_number(distance)?,
        }
    } else if let Some(distance) = position.strip_prefix(BEFORE_ENTRY_POINT) {
        ExecutableAnchor::BeforeEntryPoint {
            distance: offset_number(distance)?,
        }
    } else if let Some(section) = position.strip_prefix(WHOLE_SECTION) {
        ExecutableAnchor::WholeSection {
            section: offset_number(section)?,
            start_only_from_length: None,
        }
    } else if let Some(distance) = position.strip_prefix(LAST_SECTION) {
        ExecutableAnchor::LastSectionStart {
            distance: offset_number(distance)?,
        }
    } else if let Some(rest) = position.strip_prefix(SECTION) {
        let malformed = MalformedExtendedLine::OffsetMalformed;
        let (section, rest) = scanned_number(rest).ok_or(malformed.clone())?;
        let rest = rest
            .strip_prefix(&[SECTION_DISTANCE_MARK])
            .ok_or(MalformedExtendedLine::OffsetMalformed)?;
        let (distance, _ignored_by_the_format) = scanned_number(rest).ok_or(malformed)?;
        ExecutableAnchor::SectionStart { section, distance }
    } else {
        return Err(MalformedExtendedLine::OffsetMalformed);
    };
    Ok(Placement::InExecutable { anchor, shift })
}

fn is_executable_offset(field: &[u8]) -> bool {
    field.starts_with(VERSION_INFO)
        || field.starts_with(SECTION)
        || EXECUTABLE_OFFSET_PREFIXES
            .iter()
            .any(|prefix| field.starts_with(prefix))
}

pub fn without_trailer(name: &[u8]) -> &[u8] {
    name.windows(NAME_TRAILER.len())
        .position(|window| window == NAME_TRAILER)
        .and_then(|position| name.get(..position))
        .unwrap_or(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_macro_group_is_below_32_whatever_follows_its_number() {
        for (field, group) in [
            (&b"$0$"[..], Some(0)),
            (b"$31$", Some(31)),
            (b"$1x$", Some(1)),
            (b"$ +1$", Some(1)),
            (b"$1", Some(1)),
            (b"$1$,5", Some(1)),
            (b"$4294967327$", Some(31)),
            (b"$32$", None),
            (b"$-1$", None),
            (b"$$", None),
            (b"$x$", None),
            (b"$1,5$", None),
        ] {
            assert_eq!(
                read_offset(field, GENERIC_TARGET).ok(),
                group
                    .and_then(MacroGroup::numbered)
                    .map(Offset::SeenByMacros),
                "{}",
                field.escape_ascii()
            );
        }
    }
}
