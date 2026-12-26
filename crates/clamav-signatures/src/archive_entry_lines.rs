use std::fmt;
use std::num::NonZeroU32;

use debar_image::{KindCondition, ObjectKind, SizeCondition};

use crate::container_lines::{ContainerLine, ReadContainerLine, loaded_name};
use crate::ignore_list::{IgnoreList, hex_value};
use crate::name_classes::indicator_named;
use crate::numbers::whole_number;
use crate::posix_expression_syntax::{MalformedPosixExpression, translate_posix};

const COMMENT_MARK: u8 = b'#';
const FIELD_SEPARATOR: u8 = b':';
const FIELD_COUNT: usize = 9;
const LONGEST_LINE: usize = 8190;
const ANY: &[u8] = b"*";
const NOT_ENCRYPTED: u32 = 0;
const ENCRYPTED: u32 = 1;
const ENCRYPTED_OR_NOT: u32 = 2;
const LARGEST_SIZE_AN_ENTRY_CAN_HAVE: u32 = i32::MAX.unsigned_abs();
const POSITION_STANDING_FOR_ANY: u32 = u32::MAX;
const CHECK_NO_LINE_MAY_HOLD: u32 = u32::MAX;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MalformedArchiveEntryLine {
    TooLong,
    FieldCount { found: usize },
    NotANumber(NumberField),
    EmptyName,
    EntryName(MalformedPosixExpression),
    Check,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NumberField {
    Encrypted,
    RealSize,
    CompressedSize,
    Method,
    Position,
    Depth,
}

impl NumberField {
    const fn name(self) -> &'static str {
        match self {
            Self::Encrypted => "encrypted flag",
            Self::RealSize => "original size",
            Self::CompressedSize => "compressed size",
            Self::Method => "compression method",
            Self::Position => "position",
            Self::Depth => "depth",
        }
    }
}

impl fmt::Display for MalformedArchiveEntryLine {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong => write!(formatter, "longer than {LONGEST_LINE} characters"),
            Self::FieldCount { found } => write!(
                formatter,
                "{found} fields where an archive entry signature has {FIELD_COUNT}"
            ),
            Self::NotANumber(field) => {
                write!(
                    formatter,
                    "the {} is not * or a decimal number",
                    field.name()
                )
            }
            Self::EmptyName => formatter.write_str("the signature name is empty"),
            Self::EntryName(reason) => write!(formatter, "the entry name expression: {reason}"),
            Self::Check => formatter
                .write_str("the CRC-32 is not *, or has an odd number of digits, or is ffffffff"),
        }
    }
}

pub fn read_line<'a>(
    archive: ObjectKind,
    line: &'a [u8],
    ignored: &IgnoreList,
) -> Result<ReadContainerLine<'a>, MalformedArchiveEntryLine> {
    if line.len() > LONGEST_LINE {
        return Err(MalformedArchiveEntryLine::TooLong);
    }
    if line.first() == Some(&COMMENT_MARK) {
        return Ok(ReadContainerLine::Comment);
    }
    let fields: Vec<&[u8]> = line.split(|byte| *byte == FIELD_SEPARATOR).collect();
    let [
        name,
        encrypted,
        entry_name,
        real_size,
        compressed_size,
        check,
        method,
        position,
        depth,
    ] = fields.as_slice()
    else {
        return Err(MalformedArchiveEntryLine::FieldCount {
            found: fields.len(),
        });
    };
    let encrypted = number(encrypted, NumberField::Encrypted)?;
    let real_size = number(real_size, NumberField::RealSize)?;
    let compressed_size = number(compressed_size, NumberField::CompressedSize)?;
    number(method, NumberField::Method)?;
    let position = number(position, NumberField::Position)?;
    number(depth, NumberField::Depth)?;
    let name = loaded_name(name).ok_or(MalformedArchiveEntryLine::EmptyName)?;
    if ignored.ignores(name, name) {
        return Ok(ReadContainerLine::Ignored);
    }
    let entry_name = if *entry_name == ANY {
        None
    } else {
        Some(translate_posix(entry_name).map_err(MalformedArchiveEntryLine::EntryName)?)
    };
    let stated_check = stated_check(check)?;
    let conditions = (
        std::str::from_utf8(name).ok(),
        encryption_condition(encrypted),
        size_condition(real_size),
        size_condition(compressed_size),
    );
    let (Some(name), Some(encrypted), Some(real_size), Some(compressed_size)) = conditions else {
        return Ok(ReadContainerLine::NeverReports);
    };
    Ok(ReadContainerLine::Signature(ContainerLine {
        name,
        indicator: indicator_named(name),
        container: KindCondition::Kind(archive),
        container_size: SizeCondition::Any,
        entry_name,
        compressed_size,
        real_size,
        encrypted: encrypted.required(),
        position: match position {
            None | Some(POSITION_STANDING_FOR_ANY) => SizeCondition::Any,
            Some(position) => SizeCondition::Exactly(position),
        },
        stated_check,
    }))
}

fn number(field: &[u8], which: NumberField) -> Result<Option<u32>, MalformedArchiveEntryLine> {
    if field == ANY {
        return Ok(None);
    }
    whole_number(field)
        .map(Some)
        .ok_or(MalformedArchiveEntryLine::NotANumber(which))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EncryptionCondition {
    Any,
    Encrypted(bool),
}

impl EncryptionCondition {
    const fn required(self) -> Option<bool> {
        match self {
            Self::Any => None,
            Self::Encrypted(encrypted) => Some(encrypted),
        }
    }
}

fn encryption_condition(number: Option<u32>) -> Option<EncryptionCondition> {
    match number {
        None | Some(ENCRYPTED_OR_NOT) => Some(EncryptionCondition::Any),
        Some(NOT_ENCRYPTED) => Some(EncryptionCondition::Encrypted(false)),
        Some(ENCRYPTED) => Some(EncryptionCondition::Encrypted(true)),
        Some(_) => None,
    }
}

fn size_condition(number: Option<u32>) -> Option<SizeCondition> {
    match number {
        None => Some(SizeCondition::Any),
        Some(size) if size <= LARGEST_SIZE_AN_ENTRY_CAN_HAVE => Some(SizeCondition::Exactly(size)),
        Some(_) => None,
    }
}

fn stated_check(field: &[u8]) -> Result<Option<NonZeroU32>, MalformedArchiveEntryLine> {
    if field == ANY {
        return Ok(None);
    }
    if !field.len().is_multiple_of(2) {
        return Err(MalformedArchiveEntryLine::Check);
    }
    let check = field
        .iter()
        .map_while(|digit| hex_value(*digit))
        .fold(0u32, |check, digit| (check << 4) | u32::from(digit));
    if check == CHECK_NO_LINE_MAY_HOLD {
        return Err(MalformedArchiveEntryLine::Check);
    }
    Ok(NonZeroU32::new(check))
}
