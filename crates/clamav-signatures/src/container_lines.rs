use std::fmt;
use std::num::NonZeroU32;

use debar_image::{Indicator, KindCondition, ObjectKind, SizeCondition};
use regex_syntax::hir::Hir;

use crate::extended_lines::without_trailer;
use crate::ignore_list::IgnoreList;
use crate::name_classes::indicator_named;
use crate::numbers::{outside_the_functionality_level, scanned_range, whole_number};
use crate::posix_expression_syntax::{MalformedPosixExpression, translate_posix};
use crate::type_names::{NamedType, type_named};

const COMMENT_MARK: u8 = b'#';
const FIELD_SEPARATOR: u8 = b':';
const FEWEST_FIELDS: usize = 10;
const MOST_FIELDS: usize = 12;
const ANY: &[u8] = b"*";
const RANGE_SEPARATOR: u8 = b'-';
const POSITION_OF_EVERY_MAIL_PART: u64 = 0;
const SIZE_STANDING_FOR_ANY: u32 = u32::MAX;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MalformedContainerLine {
    FieldCount { found: usize },
    LevelNotDigits,
    EmptyName,
    UnknownContainerType,
    EntryName(MalformedPosixExpression),
    Size,
    Encrypted,
}

impl fmt::Display for MalformedContainerLine {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FieldCount { found } => write!(
                formatter,
                "{found} fields where a container signature has 10 to 12"
            ),
            Self::LevelNotDigits => {
                formatter.write_str("a functionality level is not a decimal number")
            }
            Self::EmptyName => formatter.write_str("the signature name is empty"),
            Self::UnknownContainerType => formatter.write_str("the container type is unknown"),
            Self::EntryName(reason) => write!(formatter, "the entry name expression: {reason}"),
            Self::Size => formatter.write_str("a size or position is malformed"),
            Self::Encrypted => formatter.write_str("the encrypted field is not *, 0 or 1"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerLine<'a> {
    pub name: &'a str,
    pub indicator: Indicator,
    pub container: KindCondition,
    pub container_size: SizeCondition,
    pub entry_name: Option<Hir>,
    pub compressed_size: SizeCondition,
    pub real_size: SizeCondition,
    pub encrypted: Option<bool>,
    pub position: SizeCondition,
    pub stated_check: Option<NonZeroU32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadContainerLine<'a> {
    Comment,
    OutsideFunctionalityLevel,
    Ignored,
    NeverReports,
    Signature(ContainerLine<'a>),
}

pub fn read_line<'a>(
    line: &'a [u8],
    ignored: &IgnoreList,
) -> Result<ReadContainerLine<'a>, MalformedContainerLine> {
    if line.first() == Some(&COMMENT_MARK) {
        return Ok(ReadContainerLine::Comment);
    }
    let fields: Vec<&[u8]> = line.split(|byte| *byte == FIELD_SEPARATOR).collect();
    if !(FEWEST_FIELDS..=MOST_FIELDS).contains(&fields.len()) {
        return Err(MalformedContainerLine::FieldCount {
            found: fields.len(),
        });
    }
    let level = |index: usize| {
        fields
            .get(index)
            .map(|field| whole_number(field).ok_or(MalformedContainerLine::LevelNotDigits))
            .transpose()
    };
    if outside_the_functionality_level(level(10)?, None)
        || outside_the_functionality_level(None, level(11)?)
    {
        return Ok(ReadContainerLine::OutsideFunctionalityLevel);
    }
    let field = |index: usize| fields.get(index).copied().unwrap_or_default();
    let name = loaded_name(field(0)).ok_or(MalformedContainerLine::EmptyName)?;
    if ignored.ignores(name, name) {
        return Ok(ReadContainerLine::Ignored);
    }
    let name = std::str::from_utf8(name).ok();
    let container = if field(1) == ANY {
        KindCondition::AnyKind
    } else {
        let type_name = std::str::from_utf8(field(1))
            .map_err(|_| MalformedContainerLine::UnknownContainerType)?;
        match type_named(type_name).ok_or(MalformedContainerLine::UnknownContainerType)? {
            NamedType::AnyType => KindCondition::AnyKind,
            NamedType::Kind(kind) => KindCondition::Kind(kind),
        }
    };
    let entry_name = if field(3) == ANY {
        None
    } else {
        Some(translate_posix(field(3)).map_err(MalformedContainerLine::EntryName)?)
    };
    let encrypted = match field(6) {
        ANY => None,
        b"0" => Some(false),
        b"1" => Some(true),
        _ => return Err(MalformedContainerLine::Encrypted),
    };
    let container_size = size_condition(field(2))?;
    let compressed_size = size_condition(field(4))?;
    let real_size = size_condition(field(5))?;
    let position = size_condition(field(7))?;
    let Some(name) = name else {
        return Ok(ReadContainerLine::NeverReports);
    };
    let matches_a_mail_part = encrypted != Some(true)
        && position.holds(POSITION_OF_EVERY_MAIL_PART)
        && some_size_holds_for_both(compressed_size, real_size);
    if is_a_mail_message(container) && !matches_a_mail_part {
        return Ok(ReadContainerLine::NeverReports);
    }
    Ok(ReadContainerLine::Signature(ContainerLine {
        name,
        indicator: indicator_named(name),
        container,
        container_size,
        entry_name,
        compressed_size,
        real_size,
        encrypted,
        position,
        stated_check: None,
    }))
}

const fn is_a_mail_message(container: KindCondition) -> bool {
    matches!(
        container,
        KindCondition::Kind(ObjectKind::Mail | ObjectKind::Mhtml)
    )
}

fn some_size_holds_for_both(one: SizeCondition, other: SizeCondition) -> bool {
    let (lowest, highest) = sizes_held(one);
    let (other_lowest, other_highest) = sizes_held(other);
    lowest.max(other_lowest) <= highest.min(other_highest)
}

fn sizes_held(condition: SizeCondition) -> (u32, u32) {
    match condition {
        SizeCondition::Any => (0, u32::MAX),
        SizeCondition::Exactly(size) => (size, size),
        SizeCondition::Between { lowest, highest } => {
            (lowest.unwrap_or(0), highest.unwrap_or(u32::MAX))
        }
    }
}

pub fn loaded_name(field: &[u8]) -> Option<&[u8]> {
    Some(without_trailer(field)).filter(|name| !name.is_empty())
}

fn size_condition(text: &[u8]) -> Result<SizeCondition, MalformedContainerLine> {
    if text == ANY {
        return Ok(SizeCondition::Any);
    }
    if text.contains(&RANGE_SEPARATOR) {
        let (lowest, highest) = scanned_range(text).ok_or(MalformedContainerLine::Size)?;
        let bound = |value: u32| (value != 0).then_some(value);
        return Ok(match lowest {
            SIZE_STANDING_FOR_ANY => SizeCondition::Any,
            lowest if lowest == highest => SizeCondition::Exactly(lowest),
            lowest => SizeCondition::Between {
                lowest: bound(lowest),
                highest: bound(highest),
            },
        });
    }
    match whole_number(text).ok_or(MalformedContainerLine::Size)? {
        SIZE_STANDING_FOR_ANY => Ok(SizeCondition::Any),
        size => Ok(SizeCondition::Exactly(size)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_size_is_a_number_or_a_range_and_the_largest_number_stands_for_any() {
        let between = |lowest, highest| Ok(SizeCondition::Between { lowest, highest });
        for (field, condition) in [
            (&b"*"[..], Ok(SizeCondition::Any)),
            (b"4294967295", Ok(SizeCondition::Any)),
            (b"4294967295-9", Ok(SizeCondition::Any)),
            (b"4294967294", Ok(SizeCondition::Exactly(4_294_967_294))),
            (b"4294967296", Ok(SizeCondition::Exactly(0))),
            (b"", Ok(SizeCondition::Exactly(0))),
            (b"7", Ok(SizeCondition::Exactly(7))),
            (b"2-9", between(Some(2), Some(9))),
            (b"2- +9x", between(Some(2), Some(9))),
            (b"0-9", between(None, Some(9))),
            (b"2-0", between(Some(2), None)),
            (b"0-0", Ok(SizeCondition::Exactly(0))),
            (b"7-7", Ok(SizeCondition::Exactly(7))),
            (b"+7", Err(MalformedContainerLine::Size)),
            (b"2-", Err(MalformedContainerLine::Size)),
        ] {
            assert_eq!(size_condition(field), condition, "{}", field.escape_ascii());
        }
    }

    #[test]
    fn a_signature_no_part_of_a_mail_message_can_match_never_reports() {
        let read = |container: &str, fields: &str| {
            let line = format!("Own.Name:{container}:*:*:{fields}:*:*");
            read_line(line.as_bytes(), &IgnoreList::default())
                != Ok(ReadContainerLine::NeverReports)
        };
        for (fields, reports) in [
            ("*:*:*:*", true),
            ("5:5:0:0", true),
            ("0-5:5-0:*:0-3", true),
            ("*:*:1:*", false),
            ("*:*:*:1", false),
            ("*:*:*:1-0", false),
            ("5:6:*:*", false),
            ("0-5:6-0:*:*", false),
        ] {
            assert_eq!(read("CL_TYPE_MAIL", fields), reports, "{fields}");
            assert_eq!(read("CL_TYPE_MHTML", fields), reports, "{fields}");
            assert!(read("CL_TYPE_ZIP", fields), "{fields}");
            assert!(read("*", fields), "{fields}");
        }
    }
}
