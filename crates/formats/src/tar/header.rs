pub const BLOCK_BYTES: usize = 512;
pub const BLOCK_LENGTH: u64 = 512;
const NAME_BYTES: usize = 100;
const SIZE_AT: usize = 124;
const SIZE_BYTES: usize = 12;
const CHECKSUM_AT: usize = 148;
const CHECKSUM_BYTES: usize = 8;
const CHECKSUM_END: usize = CHECKSUM_AT + CHECKSUM_BYTES;
const TYPE_AT: usize = 156;
const MAGIC_AT: usize = 257;
const POSIX_MAGIC: &[u8] = b"ustar";
const MAGIC_END: usize = MAGIC_AT + POSIX_MAGIC.len();
const STANDARD_MAGIC: &[u8] = b"ustar  \0";
const STANDARD_MAGIC_END: usize = MAGIC_AT + STANDARD_MAGIC.len();
const POSIX_MAGIC_AND_VERSION: &[u8] = b"ustar\x0000";
const PREFIX_AT: usize = 345;
const SPACE: u8 = b' ';
const NOT_A_NUMBER: i32 = -1;
const IN_BASE_256: u8 = 0x80;
const BYTES_OF_A_SUM: usize = 4;
const SIGNS_OF_A_PATH: &[u8] = b"._/-+ ~@,=()";
const STARTS_OF_OTHER_KINDS: [&[u8]; 2] = [b"MZ", b"0707"];

pub type Block = [u8; BLOCK_BYTES];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryType {
    Member,
    NotFollowed,
    DataSkipped,
}

pub fn checksum_holds(block: &Block) -> bool {
    let recorded = scanned_number(field(block, CHECKSUM_AT, CHECKSUM_BYTES));
    if recorded == NOT_A_NUMBER {
        return false;
    }
    let mut unsigned_sum = 0i32;
    let mut signed_sum = 0i32;
    for (at, byte) in block.iter().enumerate() {
        let counted = if (CHECKSUM_AT..CHECKSUM_END).contains(&at) {
            SPACE
        } else {
            *byte
        };
        unsigned_sum = unsigned_sum.wrapping_add(i32::from(counted));
        signed_sum = signed_sum.wrapping_add(i32::from(i8::from_ne_bytes([counted])));
    }
    recorded == unsigned_sum || recorded == signed_sum
}

pub fn a_reader_finds_its_checksum(block: &Block) -> bool {
    if checksum_holds(block) {
        return true;
    }
    let field = block.get(CHECKSUM_AT..CHECKSUM_END).unwrap_or_default();
    let counted = |at: usize, byte: u8| {
        if (CHECKSUM_AT..CHECKSUM_END).contains(&at) {
            SPACE
        } else {
            byte
        }
    };
    let mut unsigned_sum = 0u64;
    let mut signed_sum = 0i64;
    for (at, byte) in block.iter().enumerate() {
        let byte = counted(at, *byte);
        unsigned_sum = unsigned_sum.wrapping_add(u64::from(byte));
        signed_sum = signed_sum.wrapping_add(i64::from(i8::from_ne_bytes([byte])));
    }
    let is_a_sum = |value: u64| value == unsigned_sum || value == signed_sum.unsigned_abs();
    let in_octal = field
        .split(|byte| !is_octal(*byte))
        .filter(|digits| !digits.is_empty())
        .any(|digits| is_a_sum(number_of(digits, 3, |digit| digit.wrapping_sub(b'0'))));
    let in_other_digits = field.split_first().is_some_and(|(first, rest)| {
        let last = rest.get(rest.len().saturating_sub(BYTES_OF_A_SUM)..);
        match first {
            b'+' | b'-' => is_a_sum(number_of(rest, 6, base_64_digit)),
            first if first & IN_BASE_256 != 0 => {
                is_a_sum(number_of(last.unwrap_or_default(), 8, |byte| byte))
            }
            _ => false,
        }
    });
    in_octal || in_other_digits
}

fn number_of(digits: &[u8], bits: u32, value_of: impl Fn(u8) -> u8) -> u64 {
    digits.iter().fold(0u64, |value, digit| {
        value.wrapping_shl(bits) | u64::from(value_of(*digit))
    })
}

const fn base_64_digit(digit: u8) -> u8 {
    match digit {
        b'A'..=b'Z' => digit.wrapping_sub(b'A'),
        b'a'..=b'z' => digit.wrapping_sub(b'a').wrapping_add(26),
        b'0'..=b'9' => digit.wrapping_sub(b'0').wrapping_add(52),
        b'+' => 62,
        _ => 63,
    }
}

const fn is_octal(byte: u8) -> bool {
    matches!(byte, b'0'..=b'7')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recognised {
    Standard,
    OldFashioned,
}

pub fn recognised_header(block: &Block) -> Option<Recognised> {
    let recorded = recognised_checksum(block.get(CHECKSUM_AT..CHECKSUM_END).unwrap_or_default())?;
    let sum = block
        .iter()
        .enumerate()
        .map(|(at, byte)| {
            if (CHECKSUM_AT..CHECKSUM_END).contains(&at) {
                u32::from(SPACE)
            } else {
                u32::from(*byte)
            }
        })
        .fold(0u32, u32::wrapping_add);
    if sum != recorded {
        return None;
    }
    Some(
        if block.get(MAGIC_AT..STANDARD_MAGIC_END) == Some(STANDARD_MAGIC) {
            Recognised::Standard
        } else {
            Recognised::OldFashioned
        },
    )
}

fn recognised_checksum(field: &[u8]) -> Option<u32> {
    let blanks = field.iter().take_while(|byte| is_c_space(**byte)).count();
    if blanks >= field.len() {
        return None;
    }
    let rest = field.get(blanks..).unwrap_or_default();
    let digits = rest
        .iter()
        .take_while(|byte| (b'0'..=b'7').contains(*byte))
        .count();
    let value = rest.iter().take(digits).fold(0u32, |value, digit| {
        value.wrapping_shl(3) | u32::from(digit.wrapping_sub(b'0'))
    });
    match rest.get(digits) {
        Some(next) if *next != 0 && !is_c_space(*next) => None,
        Some(_) | None => Some(value),
    }
}

pub const fn is_c_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

pub fn has_posix_magic(block: &Block) -> bool {
    block.get(MAGIC_AT..MAGIC_END) == Some(POSIX_MAGIC)
}

pub fn is_a_posix_hard_link(block: &Block) -> bool {
    is_a_hard_link(block) && has_posix_magic(block) && block.get(MAGIC_END) == Some(&0)
}

pub fn is_a_hard_link_of_another_version(block: &Block) -> bool {
    is_a_posix_hard_link(block)
        && block.get(MAGIC_AT..STANDARD_MAGIC_END) != Some(POSIX_MAGIC_AND_VERSION)
}

fn is_a_hard_link(block: &Block) -> bool {
    block.get(TYPE_AT) == Some(&b'1')
}

pub fn entry_type(block: &Block) -> EntryType {
    match block.get(TYPE_AT).copied().unwrap_or(0) {
        b'1' | b'2' | b'3' | b'4' | b'5' | b'6' | b'V' => EntryType::NotFollowed,
        b'K' | b'L' | b'N' | b'A' | b'E' | b'I' | b'g' | b'x' | b'X' => EntryType::DataSkipped,
        _ => EntryType::Member,
    }
}

pub fn is_for_every_file_after_it(block: &Block) -> bool {
    block.get(TYPE_AT) == Some(&b'g')
}

pub fn is_of_the_entry_after_it(block: &Block) -> bool {
    holds_a_long_name(block) || holds_extended_records(block)
}

pub fn holds_a_sparse_file(block: &Block) -> bool {
    block.get(TYPE_AT) == Some(&b'S')
}

pub fn holds_a_long_name(block: &Block) -> bool {
    matches!(block.get(TYPE_AT), Some(b'K' | b'L'))
}

pub fn holds_a_long_file_name(block: &Block) -> bool {
    block.get(TYPE_AT) == Some(&b'L')
}

pub fn holds_extended_records(block: &Block) -> bool {
    matches!(block.get(TYPE_AT), Some(b'g' | b'x' | b'X'))
}

pub fn size_the_format_declares(block: &Block) -> Option<u64> {
    let field = block.get(SIZE_AT..SIZE_AT.checked_add(SIZE_BYTES)?)?;
    let (first, rest) = field.split_first()?;
    if *first == IN_BASE_256 {
        return rest.iter().try_fold(0u64, |value, byte| {
            value.checked_mul(256)?.checked_add(u64::from(*byte))
        });
    }
    let blanks = field.iter().take_while(|byte| is_c_space(**byte)).count();
    let digits = field
        .get(blanks..)?
        .iter()
        .take_while(|byte| (b'0'..=b'7').contains(*byte))
        .count();
    let (digits, after) = field.get(blanks..)?.split_at_checked(digits)?;
    let is_ended = after
        .first()
        .is_none_or(|byte| *byte == 0 || is_c_space(*byte));
    if digits.is_empty() || !is_ended {
        return None;
    }
    digits.iter().try_fold(0u64, |value, digit| {
        value
            .checked_mul(8)?
            .checked_add(u64::from(digit.wrapping_sub(b'0')))
    })
}

pub fn size_is_oddly_written(block: &Block) -> bool {
    let field = block
        .get(SIZE_AT..SIZE_AT.saturating_add(SIZE_BYTES))
        .unwrap_or_default();
    size_the_format_declares(block).is_none()
        && field.iter().any(|byte| *byte != 0 && !is_c_space(*byte))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataOf {
    AFile,
    AFolder,
    ALink,
    NoFile,
}

pub fn whose_data_follows(block: &Block) -> DataOf {
    match block.get(TYPE_AT).copied().unwrap_or(0) {
        b'1' | b'2' => DataOf::ALink,
        b'3' | b'4' | b'6' | b'V' => DataOf::NoFile,
        b'5' | b'D' => DataOf::AFolder,
        _ => DataOf::AFile,
    }
}

pub fn is_named_as_a_folder(block: &Block) -> bool {
    let name = field(block, 0, NAME_BYTES);
    name.ends_with(b"/") || (name.is_empty() && has_a_prefix(block))
}

fn has_a_prefix(block: &Block) -> bool {
    has_posix_magic(block) && block.get(PREFIX_AT).is_some_and(|byte| *byte != 0)
}

pub fn checksum_is_written_as_every_reader_takes_it(block: &Block) -> bool {
    let recorded = block.get(CHECKSUM_AT..CHECKSUM_END).unwrap_or_default();
    let blanks = recorded.iter().take_while(|byte| **byte == SPACE).count();
    let after_the_blanks = recorded.get(blanks..).unwrap_or_default();
    let digits = after_the_blanks
        .iter()
        .take_while(|byte| is_octal(**byte))
        .count();
    let after_the_digits = after_the_blanks.get(digits..).unwrap_or_default();
    digits > 0
        && after_the_digits
            .iter()
            .all(|byte| matches!(*byte, 0 | SPACE))
        && checksum_holds(block)
}

pub fn can_only_be_a_header(block: &Block) -> bool {
    let recorded = block.get(..NAME_BYTES).unwrap_or_default();
    let name = field(block, 0, NAME_BYTES);
    let is_of_a_path = |byte: &u8| {
        byte.is_ascii_alphanumeric() || !byte.is_ascii() || SIGNS_OF_A_PATH.contains(byte)
    };
    let starts_another_kind = STARTS_OF_OTHER_KINDS
        .iter()
        .any(|start| name.starts_with(start));
    let is_followed_by_zeros = recorded.iter().skip(name.len()).all(|byte| *byte == 0);
    name.iter().all(is_of_a_path) && !starts_another_kind && is_followed_by_zeros
}

pub fn size_of_the_data_after(block: &Block) -> u64 {
    match entry_type(block) {
        EntryType::NotFollowed => 0,
        EntryType::Member | EntryType::DataSkipped => size_the_format_declares(block).unwrap_or(0),
    }
}

pub fn skipped_for(size: u64) -> Option<u64> {
    let into_the_block = size.checked_rem(BLOCK_LENGTH).unwrap_or(0);
    let skipped = if into_the_block != 0 || size == 0 {
        size.saturating_add(BLOCK_LENGTH.saturating_sub(into_the_block))
    } else {
        size
    };
    (as_signed_word(skipped) >= 0).then_some(skipped)
}

pub const fn blocks_for(size: u64) -> u64 {
    size.div_ceil(BLOCK_LENGTH).saturating_mul(BLOCK_LENGTH)
}

pub fn declared_size(block: &Block) -> Option<u64> {
    let size = scanned_number(field(block, SIZE_AT, SIZE_BYTES));
    u64::try_from(size).ok()
}

pub fn name(block: &Block) -> Vec<u8> {
    field(block, 0, NAME_BYTES).to_vec()
}

fn as_signed_word(value: u64) -> i32 {
    let low = u32::try_from(value & u64::from(u32::MAX)).unwrap_or(0);
    i32::from_ne_bytes(low.to_ne_bytes())
}

fn field(block: &Block, at: usize, length: usize) -> &[u8] {
    let bytes = at
        .checked_add(length)
        .and_then(|end| block.get(at..end))
        .unwrap_or_default();
    let text_length = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    bytes.get(..text_length).unwrap_or_default()
}

fn scanned_number(text: &[u8]) -> i32 {
    let mut rest = text
        .iter()
        .copied()
        .skip_while(|byte| matches!(byte, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r'))
        .peekable();
    let negative = match rest.peek() {
        Some(b'-') => {
            rest.next();
            true
        }
        Some(b'+') => {
            rest.next();
            false
        }
        _ => false,
    };
    let mut value = 0u64;
    let mut digits = 0usize;
    while let Some(digit) = rest.next_if(|byte| (b'0'..=b'7').contains(byte)) {
        value = value
            .wrapping_mul(8)
            .wrapping_add(u64::from(digit.wrapping_sub(b'0')));
        digits = digits.saturating_add(1);
    }
    if digits == 0 {
        return NOT_A_NUMBER;
    }
    as_signed_word(if negative {
        value.wrapping_neg()
    } else {
        value
    })
}
