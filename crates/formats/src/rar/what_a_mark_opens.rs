use debar_matching::ByteWork;
use debar_platform::input::{InputError, ObjectBytes};
use memchr::memchr3_iter;

use crate::little_endian::Fields;
use crate::object::Object;
use crate::rar::headers::Format;
use crate::rar::present::bytes_present;

const PIECE: u64 = 64 * 1024;
const BYTES_THAT_SHOW_A_HEADER: u64 = 128;
const UNITS_FOR_A_PIECE: u64 = 160;
const UNITS_FOR_A_PLACE_JUDGED: u64 = 2;
const UNITS_FOR_A_BLOCK_PASSED: u64 = 40;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DataBehindAnUnknownBlock {
    PassedOverToo,
    ReadAsTheNextBlock,
}

#[derive(Debug, Clone, Copy)]
struct HeaderSeen {
    starts: usize,
    size: u64,
    fits_its_fields: bool,
    a_comment_may_stand_at: Option<u64>,
}

pub fn opens_nothing(
    object: &Object<'_>,
    format: Format,
    blocks_at: u64,
) -> Result<bool, InputError> {
    if format == Format::Rar14 || begins_as_an_archive_does(object, format, blocks_at)? {
        return Ok(false);
    }
    for data in [
        DataBehindAnUnknownBlock::PassedOverToo,
        DataBehindAnUnknownBlock::ReadAsTheNextBlock,
    ] {
        if a_block_with_content_is_reached(object, format, blocks_at, data)? {
            return Ok(false);
        }
    }
    Ok(!a_header_of_content_stands_from(object, format, blocks_at)?)
}

struct BlockPassed {
    may_hold_content: bool,
    header_ends: u64,
    data: u64,
}

fn begins_as_an_archive_does(
    object: &Object<'_>,
    format: Format,
    at: u64,
) -> Result<bool, InputError> {
    object
        .work()
        .charge_within_the_budget(UNITS_FOR_A_BLOCK_PASSED)?;
    let start = bytes_present(object, at, BYTES_THAT_SHOW_A_HEADER)?;
    Ok(match format {
        Format::Rar5 => rar5::may_begin_with_a_first_header(&start),
        Format::Rar4 | Format::Rar14 => rar4::may_begin_with_a_first_header(&start),
    })
}

fn a_block_with_content_is_reached(
    object: &Object<'_>,
    format: Format,
    blocks_at: u64,
    data: DataBehindAnUnknownBlock,
) -> Result<bool, InputError> {
    let mut at = blocks_at;
    while let Some(block) = block_at(object, format, at)? {
        if block.may_hold_content {
            return Ok(true);
        }
        let next = match data {
            DataBehindAnUnknownBlock::PassedOverToo => block.header_ends.saturating_add(block.data),
            DataBehindAnUnknownBlock::ReadAsTheNextBlock => block.header_ends,
        };
        if next <= at {
            return Ok(false);
        }
        at = next;
    }
    Ok(false)
}

fn block_at(
    object: &Object<'_>,
    format: Format,
    at: u64,
) -> Result<Option<BlockPassed>, InputError> {
    object
        .work()
        .charge_within_the_budget(UNITS_FOR_A_BLOCK_PASSED)?;
    let start = bytes_present(object, at, BYTES_THAT_SHOW_A_HEADER)?;
    Ok(match format {
        Format::Rar5 => rar5::block_in(&start, at),
        Format::Rar4 | Format::Rar14 => rar4::block_in(&start, at),
    })
}

fn a_header_of_content_stands_from(
    object: &Object<'_>,
    format: Format,
    from: u64,
) -> Result<bool, InputError> {
    let length = object.length();
    let mut at = from;
    while at < length {
        object.work().charge_within_the_budget(UNITS_FOR_A_PIECE)?;
        let piece = bytes_present(object, at, PIECE.saturating_add(BYTES_THAT_SHOW_A_HEADER))?;
        object.work().charge_bytes_within_the_budget(
            ByteWork::Searched,
            u64::try_from(piece.len()).unwrap_or(u64::MAX),
        )?;
        let starts = usize::try_from(PIECE).unwrap_or(usize::MAX);
        let mut each = |header: HeaderSeen| -> Result<bool, InputError> {
            let header_at = at.saturating_add(u64::try_from(header.starts).unwrap_or(u64::MAX));
            if header.starts >= starts || header_at.saturating_add(header.size) >= length {
                return Ok(false);
            }
            if let Some(comment_at) = header.a_comment_may_stand_at
                && rar4::a_comment_stands_at(object, header_at.saturating_add(comment_at))?
            {
                return Ok(true);
            }
            Ok(header.fits_its_fields || its_check_holds(object, format, header_at, header.size)?)
        };
        let found = match format {
            Format::Rar5 => rar5::a_header_of_content_in(object, &piece, &mut each)?,
            Format::Rar4 | Format::Rar14 => {
                rar4::a_header_of_content_in(object, &piece, &mut each)?
            }
        };
        if found {
            return Ok(true);
        }
        at = at.saturating_add(PIECE);
    }
    Ok(false)
}

fn its_check_holds(
    object: &Object<'_>,
    format: Format,
    at: u64,
    size: u64,
) -> Result<bool, InputError> {
    object
        .work()
        .charge_within_the_budget(UNITS_FOR_A_BLOCK_PASSED)?;
    object
        .work()
        .charge_bytes_within_the_budget(ByteWork::Digested, size)?;
    let header = bytes_present(object, at, size)?;
    let check_bytes = match format {
        Format::Rar5 => rar5::CHECK_BYTES,
        Format::Rar4 | Format::Rar14 => rar4::CHECK_BYTES,
    };
    let Some((check, checked)) = header.split_at_checked(check_bytes) else {
        return Ok(false);
    };
    let mut crc = flate2::Crc::new();
    crc.update(checked);
    Ok(crc.sum().to_le_bytes().starts_with(check))
}

mod rar4 {
    use super::memchr3_iter;
    use super::{
        BlockPassed, Fields, HeaderSeen, InputError, Object, UNITS_FOR_A_BLOCK_PASSED,
        UNITS_FOR_A_PLACE_JUDGED, bytes_present,
    };

    pub const CHECK_BYTES: usize = 2;
    const KIND_AT: usize = 2;
    const FLAGS_AT: usize = 3;
    const SIZE_AT: usize = 5;
    const DATA_SIZE_AT: usize = 7;
    const METHOD_AT: usize = 25;
    const NAME_SIZE_AT: usize = 26;
    const BASE_HEADER: u16 = 7;
    const MAIN_HEADER: u16 = 13;
    const FILE_FIELDS: u64 = 32;
    const LARGE_SIZES: u64 = 8;
    const SALT: u64 = 8;
    const MORE_TIMES_AT_THE_LONGEST: u64 = 26;
    const KNOWN_KINDS: std::ops::RangeInclusive<u8> = 0x72..=0x7b;
    const MAIN: u8 = 0x73;
    const HEADERS_ENCRYPTED: u16 = 0x0080;
    const FILE: u8 = 0x74;
    const COMMENT: u8 = 0x75;
    const BYTES_THAT_SHOW_A_COMMENT: u64 = 3;
    const OLD_SERVICE: u8 = 0x77;
    const PROTECT: u8 = 0x78;
    const SERVICE: u8 = 0x7a;
    const KINDS_WITH_DATA: [u8; 4] = [FILE, OLD_SERVICE, PROTECT, SERVICE];
    const METHODS: std::ops::RangeInclusive<u8> = 0x30..=0x35;
    const HAS_DATA: u16 = 0x8000;
    const HAS_A_COMMENT: u16 = 0x0008;
    const HAS_LARGE_SIZES: u16 = 0x0100;
    const HAS_A_SALT: u16 = 0x0400;
    const HAS_MORE_TIMES: u16 = 0x1000;

    pub fn may_begin_with_a_first_header(start: &[u8]) -> bool {
        start
            .get(KIND_AT)
            .is_some_and(|kind| KNOWN_KINDS.contains(kind))
            || Fields::of(start).u16_at(SIZE_AT) == MAIN_HEADER
    }

    pub fn block_in(start: &[u8], at: u64) -> Option<BlockPassed> {
        let fields = Fields::of(start);
        let kind = *start.get(KIND_AT)?;
        let flags = fields.u16_at(FLAGS_AT);
        let size = fields.u16_at(SIZE_AT);
        let is_a_file = matches!(kind, FILE | SERVICE) && file_header_in(start, 0).is_some();
        let hides_every_header =
            kind == MAIN && flags & HEADERS_ENCRYPTED != 0 && size == MAIN_HEADER;
        (size >= BASE_HEADER).then(|| BlockPassed {
            may_hold_content: is_a_file || hides_every_header,
            header_ends: at.saturating_add(u64::from(size)),
            data: if flags & HAS_DATA == 0 && !KINDS_WITH_DATA.contains(&kind) {
                0
            } else {
                u64::from(fields.u32_at(DATA_SIZE_AT))
            },
        })
    }

    pub fn a_header_of_content_in(
        object: &Object<'_>,
        piece: &[u8],
        each: &mut dyn FnMut(HeaderSeen) -> Result<bool, InputError>,
    ) -> Result<bool, InputError> {
        let mut judged = 0u64;
        for kind_at in memchr3_iter(FILE, SERVICE, MAIN, piece) {
            judged = judged.saturating_add(UNITS_FOR_A_PLACE_JUDGED);
            if let Some(starts) = kind_at.checked_sub(KIND_AT)
                && let Some(header) =
                    file_header_in(piece, starts).or_else(|| encrypting_header_in(piece, starts))
                && each(header)?
            {
                return Ok(true);
            }
        }
        object.work().charge_within_the_budget(judged)?;
        Ok(false)
    }

    pub fn a_comment_stands_at(object: &Object<'_>, at: u64) -> Result<bool, InputError> {
        object
            .work()
            .charge_within_the_budget(UNITS_FOR_A_BLOCK_PASSED)?;
        let start = bytes_present(object, at, BYTES_THAT_SHOW_A_COMMENT)?;
        Ok(start.get(KIND_AT) == Some(&COMMENT))
    }

    fn encrypting_header_in(piece: &[u8], starts: usize) -> Option<HeaderSeen> {
        let header = piece.get(starts..)?;
        let fields = Fields::of(header);
        let hides_every_header = header.get(KIND_AT) == Some(&MAIN)
            && fields.u16_at(FLAGS_AT) & HEADERS_ENCRYPTED != 0
            && fields.u16_at(SIZE_AT) == MAIN_HEADER;
        hides_every_header.then_some(HeaderSeen {
            starts,
            size: u64::from(MAIN_HEADER),
            fits_its_fields: false,
            a_comment_may_stand_at: None,
        })
    }

    fn file_header_in(piece: &[u8], starts: usize) -> Option<HeaderSeen> {
        let header = piece
            .get(starts..)
            .filter(|header| header.get(KIND_AT) != Some(&MAIN))?;
        if !METHODS.contains(header.get(METHOD_AT)?) {
            return None;
        }
        let fields = Fields::of(header);
        let name = u64::from(fields.u16_at(NAME_SIZE_AT));
        let flags = fields.u16_at(FLAGS_AT);
        let size = u64::from(fields.u16_at(SIZE_AT));
        let where_flagged = |flag: u16, bytes: u64| if flags & flag == 0 { 0 } else { bytes };
        let stated = FILE_FIELDS
            .saturating_add(where_flagged(HAS_LARGE_SIZES, LARGE_SIZES))
            .saturating_add(name);
        let longest = stated
            .saturating_add(where_flagged(HAS_A_SALT, SALT))
            .saturating_add(where_flagged(HAS_MORE_TIMES, MORE_TIMES_AT_THE_LONGEST));
        if name == 0 || fields.u32_at(DATA_SIZE_AT) == 0 || size < stated {
            return None;
        }
        Some(HeaderSeen {
            starts,
            size,
            fits_its_fields: size <= longest,
            a_comment_may_stand_at: (flags & HAS_A_COMMENT != 0).then_some(stated),
        })
    }
}

mod rar5 {
    use super::memchr3_iter;
    use super::{BlockPassed, HeaderSeen, InputError, Object, UNITS_FOR_A_PLACE_JUDGED};

    pub const CHECK_BYTES: usize = 4;
    const SIZE_FIELD_BYTES: usize = 3;
    const KIND_BYTES: u64 = 1;
    const KNOWN_KINDS: std::ops::RangeInclusive<u64> = 1..=5;
    const FILE: u8 = 2;
    const SERVICE: u8 = 3;
    const ENCRYPTION_KIND: u8 = 4;
    const ENCRYPTION: u64 = 4;
    const EVERY_FLAG_OF_A_FIRST_HEADER: u64 = 0x07;
    const EVERY_ARCHIVE_FLAG: u64 = 0x1f;
    const HAS_A_VOLUME_NUMBER: u64 = 0x02;
    const ROUNDS_AND_SALT_BYTES: usize = 17;
    const PASSWORD_CHECK_BYTES: usize = 12;
    const HAS_EXTRA: u64 = 0x01;
    const HAS_DATA: u64 = 0x02;
    const EVERY_FILE_FLAG: u64 = 0x0f;
    const DIRECTORY: u64 = 0x01;
    const TIME_PRESENT: u64 = 0x02;
    const CHECK_PRESENT: u64 = 0x04;
    const LAST_COMPRESSION_VERSION: u64 = 1;
    const COMPRESSION_VERSION_BITS: u64 = 0x3f;
    const METHOD_SHIFT: u32 = 7;
    const METHOD_BITS: u64 = 0x07;
    const LAST_METHOD: u64 = 5;
    const LAST_HOST: u64 = 1;
    const VALUE_BITS: u8 = 0x7f;

    struct Numbers<'h> {
        bytes: &'h [u8],
        taken: usize,
    }

    impl<'h> Numbers<'h> {
        const fn of(bytes: &'h [u8]) -> Self {
            Self { bytes, taken: 0 }
        }

        fn next(&mut self) -> Option<u64> {
            let mut value = 0u64;
            let mut shift = 0u32;
            loop {
                let byte = *self.bytes.get(self.taken)?;
                self.taken = self.taken.checked_add(1)?;
                value |= u64::from(byte & VALUE_BITS).checked_shl(shift)?;
                if byte <= VALUE_BITS {
                    return Some(value);
                }
                shift = shift.checked_add(VALUE_BITS.count_ones())?;
            }
        }

        fn passes_over(&mut self, bytes: usize) {
            self.taken = self.taken.saturating_add(bytes);
        }

        fn taken(&self) -> u64 {
            u64::try_from(self.taken).unwrap_or(u64::MAX)
        }
    }

    pub fn may_begin_with_a_first_header(start: &[u8]) -> bool {
        let Some(behind_its_check) = start.get(CHECK_BYTES..) else {
            return false;
        };
        let mut numbers = Numbers::of(behind_its_check);
        let kind = numbers
            .next()
            .filter(|size| *size > 0)
            .and_then(|_| numbers.next());
        kind.is_some_and(|kind| KNOWN_KINDS.contains(&kind))
            || (1..=SIZE_FIELD_BYTES).any(|size_bytes| {
                behind_its_check
                    .split_at_checked(size_bytes)
                    .is_some_and(|(size, header)| is_a_first_header_damaged_once(size, header))
            })
    }

    fn is_a_first_header_damaged_once(size: &[u8], header: &[u8]) -> bool {
        let Some((kind, fields)) = header.split_first() else {
            return false;
        };
        let its_kind_is_known = KNOWN_KINDS.contains(&u64::from(*kind));
        let mut numbers = Numbers::of(size);
        let size = numbers.next().filter(|_| numbers.taken == size.len());
        [
            size_of_a_main_header(fields),
            size_of_an_encryption_header(fields),
        ]
        .into_iter()
        .flatten()
        .any(|stated| its_kind_is_known || size == Some(stated))
    }

    pub fn block_in(start: &[u8], at: u64) -> Option<BlockPassed> {
        let mut numbers = Numbers::of(start.get(CHECK_BYTES..)?);
        let size = numbers.next().filter(|size| *size > 0)?;
        let header_ends = at
            .saturating_add(u64::try_from(CHECK_BYTES).unwrap_or(u64::MAX))
            .saturating_add(numbers.taken());
        let header = start
            .get(CHECK_BYTES..)
            .and_then(|start| start.get(numbers.taken..))?;
        let mut numbers = Numbers::of(header);
        let kind = numbers.next()?;
        let flags = numbers.next()?;
        if flags & HAS_EXTRA != 0 {
            numbers.next()?;
        }
        let is_a_file = (kind == u64::from(FILE) || kind == u64::from(SERVICE))
            && size_its_fields_state(header).is_some_and(|stated| stated <= size);
        let hides_every_header = kind == ENCRYPTION
            && header
                .get(1..)
                .and_then(size_of_an_encryption_header)
                .is_some_and(|stated| stated == size);
        Some(BlockPassed {
            may_hold_content: is_a_file || hides_every_header,
            header_ends: header_ends.saturating_add(size),
            data: if flags & HAS_DATA == 0 {
                0
            } else {
                numbers.next()?
            },
        })
    }

    fn size_of_a_main_header(fields: &[u8]) -> Option<u64> {
        let mut numbers = Numbers::of(fields);
        let extra = match numbers
            .next()
            .filter(|flags| *flags <= EVERY_FLAG_OF_A_FIRST_HEADER)?
        {
            flags if flags & HAS_EXTRA == 0 => 0,
            _ => numbers.next()?,
        };
        let archive_flags = numbers
            .next()
            .filter(|flags| *flags <= EVERY_ARCHIVE_FLAG)?;
        if archive_flags & HAS_A_VOLUME_NUMBER != 0 {
            numbers.next()?;
        }
        numbers.taken().checked_add(KIND_BYTES)?.checked_add(extra)
    }

    fn size_of_an_encryption_header(fields: &[u8]) -> Option<u64> {
        let mut numbers = Numbers::of(fields);
        let _flags = numbers
            .next()
            .filter(|flags| *flags <= EVERY_FLAG_OF_A_FIRST_HEADER)?;
        let _version = numbers.next().filter(|version| *version == 0)?;
        let checks_the_password = numbers.next().filter(|flags| *flags <= 1)? == 1;
        numbers.passes_over(ROUNDS_AND_SALT_BYTES);
        if checks_the_password {
            numbers.passes_over(PASSWORD_CHECK_BYTES);
        }
        numbers.taken().checked_add(KIND_BYTES)
    }

    pub fn a_header_of_content_in(
        object: &Object<'_>,
        piece: &[u8],
        each: &mut dyn FnMut(HeaderSeen) -> Result<bool, InputError>,
    ) -> Result<bool, InputError> {
        let mut judged = 0u64;
        for kind_at in memchr3_iter(FILE, SERVICE, ENCRYPTION_KIND, piece) {
            judged = judged.saturating_add(UNITS_FOR_A_PLACE_JUDGED);
            let Some(header) = piece.get(kind_at..) else {
                continue;
            };
            let encrypts = header.first() == Some(&ENCRYPTION_KIND);
            let stated = if encrypts {
                header.get(1..).and_then(size_of_an_encryption_header)
            } else {
                size_its_fields_state(header)
            };
            let Some(stated) = stated else {
                continue;
            };
            for size_bytes in 1..=SIZE_FIELD_BYTES {
                if let Some(header) = header_around(piece, kind_at, size_bytes, stated)
                    && each(HeaderSeen {
                        fits_its_fields: header.fits_its_fields && !encrypts,
                        ..header
                    })?
                {
                    return Ok(true);
                }
            }
        }
        object.work().charge_within_the_budget(judged)?;
        Ok(false)
    }

    fn header_around(
        piece: &[u8],
        kind_at: usize,
        size_bytes: usize,
        stated: u64,
    ) -> Option<HeaderSeen> {
        let size_at = kind_at.checked_sub(size_bytes)?;
        let starts = size_at.checked_sub(CHECK_BYTES)?;
        let mut numbers = Numbers::of(piece.get(size_at..kind_at)?);
        let size = numbers.next()?;
        if numbers.taken != size_bytes || size < stated {
            return None;
        }
        Some(HeaderSeen {
            starts,
            size: u64::try_from(kind_at.checked_sub(starts)?)
                .ok()?
                .checked_add(size)?,
            fits_its_fields: size == stated,
            a_comment_may_stand_at: None,
        })
    }

    fn size_its_fields_state(header: &[u8]) -> Option<u64> {
        let mut numbers = Numbers::of(header);
        let _kind = numbers.next()?;
        let flags = numbers.next()?;
        if flags & HAS_DATA == 0 {
            return None;
        }
        let extra = if flags & HAS_EXTRA == 0 {
            0
        } else {
            numbers.next()?
        };
        let _data = numbers.next().filter(|data| *data > 0)?;
        let file_flags = numbers.next()?;
        if file_flags > EVERY_FILE_FLAG || file_flags & DIRECTORY != 0 {
            return None;
        }
        let _unpacked = numbers.next()?;
        let _attributes = numbers.next()?;
        for (flag, bytes) in [(TIME_PRESENT, 4), (CHECK_PRESENT, 4)] {
            if file_flags & flag != 0 {
                numbers.passes_over(bytes);
            }
        }
        let compression = numbers.next()?;
        let is_a_known_one = compression & COMPRESSION_VERSION_BITS <= LAST_COMPRESSION_VERSION
            && compression >> METHOD_SHIFT & METHOD_BITS <= LAST_METHOD;
        let host = numbers.next()?;
        let name = numbers.next()?;
        (is_a_known_one && host <= LAST_HOST && name > 0)
            .then(|| numbers.taken().saturating_add(name).checked_add(extra))
            .flatten()
    }
}

#[cfg(test)]
mod tests {
    use debar_matching::WorkMeter;

    use super::*;

    const RAR4: &[u8] = b"Rar!\x1a\x07\x00";
    const RAR5: &[u8] = b"Rar!\x1a\x07\x01\x00";
    const PROGRAM: &[u8] = b"a program holds words, its tables and more words of it. ";

    fn nothing_is_opened_in(format: Format, mark: &[u8], behind: &[&[u8]]) -> bool {
        let bytes = [&[mark], behind].concat().concat();
        let object = Object::held(bytes, WorkMeter::unlimited());
        opens_nothing(&object, format, u64::try_from(mark.len()).unwrap()).unwrap()
    }

    fn rar4_header(kind: u8, flags: u16, fields: &[u8], beside: usize) -> Vec<u8> {
        let size = [7, fields.len(), beside].into_iter().sum::<usize>();
        let mut header = vec![kind];
        header.extend(flags.to_le_bytes());
        header.extend(u16::try_from(size).unwrap().to_le_bytes());
        header.extend(fields);
        header.extend(vec![0; beside]);
        let mut crc = flate2::Crc::new();
        crc.update(&header);
        [&crc.sum().to_le_bytes()[..2], &header].concat()
    }

    fn rar4_file(kind: u8, beside: usize) -> Vec<u8> {
        let mut fields = 5u32.to_le_bytes().to_vec();
        fields.extend(5u32.to_le_bytes());
        fields.extend([3, 0, 0, 0, 0, 0, 0, 0, 0, 29, 0x33, 1, 0, 0, 0, 0, 0, b'a']);
        rar4_header(kind, 0x8000, &fields, beside)
    }

    fn rar5_header(fields: &[u8], beside: usize) -> Vec<u8> {
        let fields = [fields, &vec![0; beside]].concat();
        let mut header = vec![u8::try_from(fields.len()).unwrap()];
        header.extend(fields);
        let mut crc = flate2::Crc::new();
        crc.update(&header);
        [&crc.sum().to_le_bytes()[..], &header].concat()
    }

    fn rar5_file(kind: u8, beside: usize) -> Vec<u8> {
        rar5_header(&[kind, 2, 5, 0, 5, 0, 0, 0, 1, b'a'], beside)
    }

    fn with_a_wrong_check(mut header: Vec<u8>) -> Vec<u8> {
        header[0] ^= 1;
        header
    }

    #[test]
    fn a_mark_in_front_of_words_or_tables_opens_nothing() {
        let zeros = vec![0; 200_000];
        for behind in [PROGRAM, b"", b"\0\0\0", &zeros, &PROGRAM.repeat(9_000)] {
            assert!(nothing_is_opened_in(Format::Rar4, RAR4, &[behind]));
            assert!(nothing_is_opened_in(Format::Rar5, RAR5, &[behind]));
        }
    }

    #[test]
    fn a_file_header_behind_a_mark_is_seen_wherever_it_stands_and_whatever_its_check() {
        for before in [0, 1, 50, 65_520, 65_530, 65_536, 131_100] {
            let words: Vec<u8> = PROGRAM.iter().copied().cycle().take(before).collect();
            for (format, mark, headers) in [
                (
                    Format::Rar4,
                    RAR4,
                    [
                        rar4_file(0x74, 0),
                        with_a_wrong_check(rar4_file(0x74, 0)),
                        rar4_file(0x74, 300),
                        rar4_file(0x7a, 0),
                    ],
                ),
                (
                    Format::Rar5,
                    RAR5,
                    [
                        rar5_file(2, 0),
                        with_a_wrong_check(rar5_file(2, 0)),
                        rar5_file(2, 90),
                        rar5_file(3, 0),
                    ],
                ),
            ] {
                for header in headers {
                    assert!(
                        !nothing_is_opened_in(format, mark, &[&words, &header, PROGRAM]),
                        "{format:?} {before} {header:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_first_header_damaged_in_one_byte_is_still_one() {
        let main4 = rar4_header(0x73, 0x80, &[0; 6], 0);
        let main5 = rar5_header(&[1, 0, 0], 0);
        let encryption = rar5_header(&[&[4, 0, 0, 1, 15][..], &[7; 28]].concat(), 0);
        for (format, mark, header) in [
            (Format::Rar4, RAR4, main4),
            (Format::Rar5, RAR5, main5),
            (Format::Rar5, RAR5, encryption),
        ] {
            for at in 0..header.len().min(14) {
                for damage in [0, 1, 0x80, 0xaa, 0xff] {
                    let mut damaged = header.clone();
                    damaged[at] = damage;
                    assert!(
                        !nothing_is_opened_in(format, mark, &[&damaged, &[0xcc; 90]]),
                        "{format:?} {at} {damaged:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_whole_header_that_says_the_headers_are_encrypted_is_seen_wherever_it_stands() {
        let main4 = rar4_header(0x73, 0x80, &[0; 6], 0);
        let encryption = rar5_header(&[&[4, 0, 0, 1, 15][..], &[7; 28]].concat(), 0);
        for (format, mark, header) in [
            (Format::Rar4, RAR4, main4),
            (Format::Rar5, RAR5, encryption),
        ] {
            let behind = |header: &[u8]| nothing_is_opened_in(format, mark, &[PROGRAM, header]);
            assert!(!behind(&[&header, PROGRAM].concat()), "{format:?}");
            assert!(behind(&[&with_a_wrong_check(header), PROGRAM].concat()));
        }
    }

    #[test]
    fn a_file_reached_past_blocks_of_no_known_kind_is_seen_though_nothing_else_shows_it() {
        let unknown = |data: u8| {
            let mut block = rar4_header(0x41, 0x8000, &[data, 0, 0, 0], 4);
            block.extend(vec![0xcc; usize::from(data)]);
            block
        };
        let file = with_a_wrong_check(rar4_file(0x74, 300));
        let past_one = [unknown(9), file.clone()].concat();
        assert!(!nothing_is_opened_in(
            Format::Rar4,
            RAR4,
            &[&past_one, PROGRAM]
        ));
        let read_as_blocks = [rar4_header(0x41, 0x8000, &[9, 0, 0, 0], 4), file.clone()].concat();
        assert!(!nothing_is_opened_in(
            Format::Rar4,
            RAR4,
            &[&read_as_blocks, PROGRAM]
        ));
        let encrypted = [unknown(9), rar4_header(0x73, 0x80, &[0; 6], 0)].concat();
        assert!(!nothing_is_opened_in(
            Format::Rar4,
            RAR4,
            &[&encrypted, PROGRAM]
        ));
        let mut unknown5 = rar5_header(&[9, 2, 7], 0);
        unknown5.extend([0xcc; 7]);
        let file5 = with_a_wrong_check(rar5_file(2, 90));
        assert!(!nothing_is_opened_in(
            Format::Rar5,
            RAR5,
            &[&unknown5, &file5, PROGRAM]
        ));
    }

    #[test]
    fn every_byte_searched_is_charged_and_no_more_in_a_longer_object() {
        for bytes in [&b"tttttttt"[..], b"\x02\x02\x02\x02", b"\0"] {
            for (format, mark) in [(Format::Rar4, RAR4), (Format::Rar5, RAR5)] {
                let units = |length: usize| {
                    let behind = [&[0; 16][..], &bytes.repeat(length / bytes.len())].concat();
                    let object = Object::held([mark, &behind].concat(), WorkMeter::unlimited());
                    let before = object.work().spent();
                    let blocks_at = u64::try_from(mark.len()).unwrap();
                    opens_nothing(&object, format, blocks_at).unwrap();
                    object.work().spent() - before
                };
                let (once, twice) = (units(1 << 20), units(1 << 21));
                assert!(once >= 1 << 12, "{format:?} {once}");
                assert!(twice <= once * 5 / 2, "{format:?} {once} {twice}");
            }
        }
    }
}
