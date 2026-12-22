use std::ops::Range;

pub const TAR_BLOCK: usize = 512;

const NAME_FIELD: Range<usize> = 0..100;
const SIZE_FIELD: Range<usize> = 124..136;
const TYPE_FLAG: usize = 156;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TarMemberHeader {
    pub name: String,
    pub size: usize,
    pub is_a_regular_file: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TarBlock {
    End,
    Member(TarMemberHeader),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TarHeaderError {
    Truncated,
    SizeNotOctal { member: String },
}

pub fn tar_block(block: &[u8]) -> Result<TarBlock, TarHeaderError> {
    let block = block.get(..TAR_BLOCK).ok_or(TarHeaderError::Truncated)?;
    if block.iter().all(|byte| *byte == 0) {
        return Ok(TarBlock::End);
    }
    let name_field = block.get(NAME_FIELD).ok_or(TarHeaderError::Truncated)?;
    let name_length = name_field
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(name_field.len());
    let name =
        String::from_utf8_lossy(name_field.get(..name_length).unwrap_or_default()).into_owned();
    let size =
        block
            .get(SIZE_FIELD)
            .and_then(octal)
            .ok_or_else(|| TarHeaderError::SizeNotOctal {
                member: name.clone(),
            })?;
    Ok(TarBlock::Member(TarMemberHeader {
        name,
        size,
        is_a_regular_file: matches!(block.get(TYPE_FLAG), Some(b'\0' | b'0')),
    }))
}

fn octal(field: &[u8]) -> Option<usize> {
    let field = field.trim_ascii_start();
    let digits: Vec<u8> = field
        .strip_prefix(b"+")
        .unwrap_or(field)
        .iter()
        .copied()
        .take_while(|byte| (b'0'..=b'7').contains(byte))
        .collect();
    if digits.is_empty() {
        return None;
    }
    digits.iter().try_fold(0usize, |value, digit| {
        value
            .checked_mul(8)?
            .checked_add(usize::from(digit.checked_sub(b'0')?))
    })
}
