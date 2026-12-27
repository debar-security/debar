use std::fmt;

use debar_image::{KindCondition, ObjectKind, ZipCipher};

use crate::ignore_list::{IgnoreList, hex_value};
use crate::logical_lines::{MalformedLogicalLine, ReadDescription, read_target_description};
use crate::numbers::whole_number;

const COMMENT_MARK: u8 = b'#';
const FIELD_SEPARATOR: u8 = b';';
const LONGEST_LINE: usize = 8190;
const TARGET_WHERE_NONE_IS_NAMED: u32 = 0;
const STORED_IN_CLEAR_TEXT: u32 = 0;
const STORED_IN_HEXADECIMAL: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MalformedPasswordLine {
    TooLong,
    TooFewFields,
    Attributes(MalformedLogicalLine),
    ArchiveOfAnotherKind,
    StorageType,
    Hexadecimal,
}

impl fmt::Display for MalformedPasswordLine {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong => write!(formatter, "longer than {LONGEST_LINE} characters"),
            Self::TooFewFields => formatter.write_str("fewer than four fields"),
            Self::Attributes(reason) => write!(formatter, "{reason}"),
            Self::ArchiveOfAnotherKind => formatter
                .write_str("the Container attribute names a kind other than any, ZIP or RAR"),
            Self::StorageType => formatter.write_str("the storage type is not a decimal number"),
            Self::Hexadecimal => {
                formatter.write_str("the password is not an even number of hexadecimal digits")
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriedOn {
    ZipArchives,
    AnyArchive,
    RarArchives,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadPasswordLine {
    Comment,
    Ignored,
    OutsideFunctionalityLevel,
    TargetNotLoaded,
    NotLoaded,
    Password {
        tried_on: TriedOn,
        cipher: ZipCipher,
    },
}

pub fn read_line(
    line: &[u8],
    ignored: &IgnoreList,
) -> Result<ReadPasswordLine, MalformedPasswordLine> {
    if line.len() > LONGEST_LINE {
        return Err(MalformedPasswordLine::TooLong);
    }
    if line.first() == Some(&COMMENT_MARK) {
        return Ok(ReadPasswordLine::Comment);
    }
    let text = line.split(|byte| *byte == 0).next().unwrap_or_default();
    let mut fields = text.split(|byte| *byte == FIELD_SEPARATOR);
    let (Some(name), Some(attributes), Some(storage_type), Some(password)) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return Err(MalformedPasswordLine::TooFewFields);
    };
    if ignored.ignores(name, name) {
        return Ok(ReadPasswordLine::Ignored);
    }
    let description = read_target_description(attributes, Some(TARGET_WHERE_NONE_IS_NAMED))
        .map_err(MalformedPasswordLine::Attributes)?;
    let conditions = match description {
        ReadDescription::NotLoaded => return Ok(ReadPasswordLine::NotLoaded),
        ReadDescription::OutsideFunctionalityLevel => {
            return Ok(ReadPasswordLine::OutsideFunctionalityLevel);
        }
        ReadDescription::TargetNotLoaded => return Ok(ReadPasswordLine::TargetNotLoaded),
        ReadDescription::Applies { conditions, .. } => conditions,
    };
    let tried_on = match conditions.container {
        None | Some(KindCondition::AnyKind) => TriedOn::AnyArchive,
        Some(KindCondition::Kind(ObjectKind::Zip)) => TriedOn::ZipArchives,
        Some(KindCondition::Kind(ObjectKind::Rar)) => TriedOn::RarArchives,
        Some(KindCondition::Kind(_)) => return Err(MalformedPasswordLine::ArchiveOfAnotherKind),
    };
    let cipher = match whole_number(storage_type).ok_or(MalformedPasswordLine::StorageType)? {
        STORED_IN_CLEAR_TEXT => ZipCipher::keyed_by(password),
        STORED_IN_HEXADECIMAL => ZipCipher::keyed_by(
            &from_hexadecimal(password).ok_or(MalformedPasswordLine::Hexadecimal)?,
        ),
        _ => return Ok(ReadPasswordLine::NotLoaded),
    };
    Ok(ReadPasswordLine::Password { tried_on, cipher })
}

fn from_hexadecimal(digits: &[u8]) -> Option<Vec<u8>> {
    let (pairs, left_over) = digits.as_chunks::<2>();
    if !left_over.is_empty() {
        return None;
    }
    pairs
        .iter()
        .map(|[high, low]| {
            hex_value(*high)?
                .checked_mul(16)?
                .checked_add(hex_value(*low)?)
        })
        .collect()
}
