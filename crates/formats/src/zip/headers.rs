use std::ops::RangeInclusive;

use debar_platform::input::{InputError, ObjectBytes};

use crate::little_endian::{Fields, read_within};
use crate::module::{ContainerEntry, IfItFails, ListedMember, ReadAs, ToldByItsListing};
use crate::object::Object;
use crate::zip::directories::charge_a_structure;
use crate::zip::listed_sizes::{sizes_however_its_zip64_field_is_read, told_by_a_central_record};

pub const LOCAL_HEADER_MAGIC: [u8; 4] = *b"PK\x03\x04";
const SIZE_IN_A_ZIP64_FIELD: u64 = 0xffff_ffff;
pub const CENTRAL_HEADER_MAGIC: [u8; 4] = *b"PK\x01\x02";
const DATA_DESCRIPTOR_MAGIC_LENGTH: u64 = 4;
pub const LOCAL_HEADER_LENGTH: u64 = 30;
pub const CENTRAL_HEADER_LENGTH: u64 = 46;
const LONGEST_NAME_TESTED: u64 = 255;
pub const ENCRYPTED: u16 = 0x0001;
pub const SIZES_IN_A_DATA_DESCRIPTOR: u16 = 0x0008;
const MASKED_HEADER: u16 = 0x2000;
const FLAGS_OF_NO_MEANING: u16 = 0xd780;
const VERSION_MASK: u16 = 0x00ff;
const VERSIONS_NEEDED: [u16; 14] = [10, 11, 20, 21, 25, 27, 45, 46, 50, 51, 52, 61, 62, 63];
const METHODS_DEFINED: [(u16, u16); 2] = [(0, 20), (93, 99)];
const METHOD_ENDS_AT: usize = 10;
const PATH_LENGTHS: RangeInclusive<usize> = 1..=4096;
const METHODS_READ_WITHOUT_A_DIRECTORY: [u16; 12] = [0, 1, 6, 8, 9, 12, 14, 20, 93, 95, 98, 99];
const METHODS_DECODED: [u16; 5] = [STORED, IMPLODED, DEFLATED, DEFLATED_64, BZIP2];
const FIELDS_THAT_TELL_A_HEADER: usize = 2;
const FIELDS_THAT_MAY_BE_DAMAGED: usize = 1;
const START_OF_EVERY_MAGIC: [u8; 2] = *b"PK";
pub const STORED: u16 = 0;
pub const IMPLODED: u16 = 6;
pub const DEFLATED: u16 = 8;
pub const DEFLATED_64: u16 = 9;
pub const BZIP2: u16 = 12;
const ZSTANDARD: u16 = 93;
const DEFLATE_METHODS: &[u16] = &[DEFLATED, DEFLATED_64];
const BZIP2_LEVEL_AT: usize = 3;

struct NothingCompressed {
    methods: &'static [u16],
    data: &'static [u8],
}

const NOTHING_COMPRESSED: [NothingCompressed; 7] = [
    NothingCompressed {
        methods: DEFLATE_METHODS,
        data: b"\x03\x00",
    },
    NothingCompressed {
        methods: DEFLATE_METHODS,
        data: b"\x01\x00\x00\xff\xff",
    },
    NothingCompressed {
        methods: DEFLATE_METHODS,
        data: b"\x00\x00\x00\xff\xff\x03\x00",
    },
    NothingCompressed {
        methods: DEFLATE_METHODS,
        data: b"\x00\x00\x00\xff\xff\x01\x00\x00\xff\xff",
    },
    NothingCompressed {
        methods: &[BZIP2],
        data: b"BZh9\x17\x72\x45\x38\x50\x90\0\0\0\0",
    },
    NothingCompressed {
        methods: &[ZSTANDARD],
        data: b"\x28\xb5\x2f\xfd\x20\x00\x01\x00\x00",
    },
    NothingCompressed {
        methods: &[ZSTANDARD],
        data: b"\x28\xb5\x2f\xfd\x24\x00\x01\x00\x00\x99\xe9\xd8\x51",
    },
];
const ENCRYPTION_HEADER_LENGTH: u64 = 12;
const OVERLAP_ALLOWANCE: u64 = 2;
const DATA_DESCRIPTOR_LENGTH: u64 = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Record {
    pub offset: u64,
    pub header_length: u64,
    pub compressed_size: u64,
    pub real_size: u64,
    pub method: u16,
    pub flags: u16,
    pub encrypted: bool,
}

impl Record {
    pub fn read_apart(&self) -> Option<ListedMember> {
        let read_as = if self.real_size == 0 {
            ReadAs::DataAlone {
                flags: self.flags,
                if_it_fails: IfItFails::TheFileIsNamed,
            }
        } else {
            ReadAs::AMemberBehindItsHeader
        };
        let (starts_at, length) = match read_as {
            ReadAs::DataAlone { .. } => (self.data_offset(), self.compressed_size),
            ReadAs::AMemberBehindItsHeader => (self.offset, self.end().saturating_sub(self.offset)),
        };
        (self.compressed_size > 0).then_some(ListedMember {
            starts_at,
            length,
            told: ToldByItsListing {
                compressed_size: self.compressed_size,
                real_size: self.real_size,
                method: self.method,
                read_as,
            },
        })
    }

    pub fn stored_data_read_as_it_lies(&self) -> Option<ListedMember> {
        let as_it_lies = Self {
            real_size: 0,
            ..*self
        };
        as_it_lies
            .read_apart()
            .filter(|_| self.method == STORED && self.compressed_size < self.real_size)
    }

    const fn sizes(&self) -> DeclaredSizes {
        DeclaredSizes {
            compressed: self.compressed_size,
            real: self.real_size,
        }
    }

    pub const fn is_of_a_header(&self) -> bool {
        self.header_length > 0
    }

    pub const fn overlaps(&self, after: &Self) -> bool {
        after.offset.saturating_add(OVERLAP_ALLOWANCE) < self.end()
    }

    pub const fn leaves_out_what_is_past_it(
        &self,
        listed: Option<DeclaredSizes>,
    ) -> Option<Rejection> {
        match listed {
            _ if self.encrypted => None,
            None => Some(Rejection::SizesInZip64Fields),
            Some(listed) if self.compressed_size < listed.compressed => Some(Rejection::CutShort),
            Some(_) => None,
        }
    }

    pub const UNREAD: Self = Self {
        offset: 0,
        header_length: 0,
        compressed_size: 0,
        real_size: 0,
        method: 0,
        flags: 0,
        encrypted: false,
    };

    pub const fn data_offset(&self) -> u64 {
        self.offset.saturating_add(self.header_length)
    }

    pub const fn end(&self) -> u64 {
        self.data_offset().saturating_add(self.compressed_size)
    }

    pub const fn same_member_as(&self, other: &Self) -> bool {
        self.offset == other.offset
            && self.header_length == other.header_length
            && self.compressed_size == other.compressed_size
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeclaredSizes {
    pub compressed: u64,
    pub real: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SizesTold {
    Nowhere,
    BesideIt(DeclaredSizes),
    ByTheListingItIsReadBy(DeclaredSizes),
}

impl DeclaredSizes {
    pub const NOTHING: Self = Self {
        compressed: 0,
        real: 0,
    };

    pub const fn either_is_nothing(self) -> bool {
        self.compressed == 0 || self.real == 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rejection {
    Masked,
    SizesInZip64Fields,
    SizesNowhereGiven,
    CutShort,
}

pub fn record_told_by_its_zip64_field(
    object: &Object<'_>,
    offset: u64,
    has_room_to_read: &mut dyn FnMut(u64) -> bool,
) -> Result<Option<Record>, InputError> {
    charge_a_structure(object)?;
    let Some(fixed) = read_within(object, offset, LOCAL_HEADER_LENGTH)? else {
        return Ok(None);
    };
    let fields = Fields::of(&fixed);
    if !has_room_to_read(u64::from(fields.u16_at(28))) {
        return Ok(None);
    }
    let Some(sizes) = sizes_however_its_zip64_field_is_read(object, offset, &fields)? else {
        return Ok(None);
    };
    let told = SizesTold::ByTheListingItIsReadBy(sizes);
    Ok(match local_record_at(object, offset, told, 0)? {
        LocalParse::Accepted { record, .. } if is_read_in_one_way(&record, object)? => Some(record),
        LocalParse::Accepted { .. }
        | LocalParse::NoHeader
        | LocalParse::HeaderCutShort
        | LocalParse::Rejected { .. } => None,
    })
}

fn is_read_in_one_way(record: &Record, object: &dyn ObjectBytes) -> Result<bool, InputError> {
    let sizes = record.sizes();
    Ok(if sizes.either_is_nothing() {
        sizes == DeclaredSizes::NOTHING && holds_nothing(record, object)?
    } else {
        record.method != STORED || sizes.compressed == sizes.real
    })
}

pub enum LocalParse {
    NoHeader,
    HeaderCutShort,
    Rejected {
        entry: ContainerEntry,
        because: Rejection,
    },
    Accepted {
        entry: ContainerEntry,
        record: Record,
    },
}

pub struct ItsStartHeld<'b> {
    object: &'b dyn ObjectBytes,
    start: Vec<u8>,
}

impl<'b> ItsStartHeld<'b> {
    pub fn read_from(object: &'b dyn ObjectBytes) -> Result<Self, InputError> {
        let held = object
            .length()
            .min(LOCAL_HEADER_LENGTH.saturating_add(LONGEST_NAME_TESTED));
        Ok(Self {
            object,
            start: read_within(object, 0, held)?.unwrap_or_default(),
        })
    }
}

impl ObjectBytes for ItsStartHeld<'_> {
    fn length(&self) -> u64 {
        self.object.length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let held = usize::try_from(offset)
            .ok()
            .and_then(|from| self.start.get(from..from.checked_add(into.len())?));
        match held {
            Some(held) => {
                into.copy_from_slice(held);
                Ok(())
            }
            None => self.object.read_at(offset, into),
        }
    }
}

pub fn local_record_at(
    object: &dyn ObjectBytes,
    offset: u64,
    told: SizesTold,
    position: u64,
) -> Result<LocalParse, InputError> {
    let Some(fixed) = read_within(object, offset, LOCAL_HEADER_LENGTH)? else {
        return Ok(LocalParse::HeaderCutShort);
    };
    if fixed.get(..LOCAL_HEADER_MAGIC.len()) != Some(LOCAL_HEADER_MAGIC.as_slice()) {
        return Ok(LocalParse::NoHeader);
    }
    let fields = Fields::of(&fixed);
    let name_length = u64::from(fields.u16_at(26));
    let extra_length = u64::from(fields.u16_at(28));
    let name_at = offset.saturating_add(LOCAL_HEADER_LENGTH);
    let mut remaining = object.length().saturating_sub(name_at);
    if remaining <= name_length {
        return Ok(LocalParse::HeaderCutShort);
    }
    let flags = fields.u16_at(6);
    let local_sizes = DeclaredSizes {
        compressed: u64::from(fields.u32_at(18)),
        real: u64::from(fields.u32_at(22)),
    };
    let entry = ContainerEntry {
        name: Some(tested_name(object, name_at, name_length)?),
        compressed_size: local_sizes.compressed,
        real_size: local_sizes.real,
        encrypted: flags & ENCRYPTED != 0,
        position,
        stated_check: Some(fields.u32_at(14)),
    };
    let rejected = |entry, because| Ok(LocalParse::Rejected { entry, because });
    if flags & MASKED_HEADER != 0 {
        return rejected(entry, Rejection::Masked);
    }
    let follow_the_data = flags & SIZES_IN_A_DATA_DESCRIPTOR != 0;
    let sizes = match told {
        SizesTold::Nowhere | SizesTold::BesideIt(_) if !follow_the_data => local_sizes,
        SizesTold::ByTheListingItIsReadBy(sizes) | SizesTold::BesideIt(sizes) => sizes,
        SizesTold::Nowhere => return rejected(entry, Rejection::SizesNowhereGiven),
    };
    remaining = remaining.saturating_sub(name_length);
    if remaining <= extra_length {
        return rejected(entry, Rejection::CutShort);
    }
    remaining = remaining.saturating_sub(extra_length);
    if remaining < sizes.compressed {
        let because = if sizes.compressed == SIZE_IN_A_ZIP64_FIELD {
            Rejection::SizesInZip64Fields
        } else {
            Rejection::CutShort
        };
        return rejected(entry, because);
    }
    let record = Record {
        offset,
        header_length: LOCAL_HEADER_LENGTH
            .saturating_add(name_length)
            .saturating_add(extra_length),
        compressed_size: sizes.compressed,
        real_size: sizes.real,
        method: fields.u16_at(8),
        flags,
        encrypted: flags & ENCRYPTED != 0,
    };
    if follow_the_data
        && matches!(told, SizesTold::BesideIt(_))
        && (remaining.saturating_sub(sizes.compressed) < DATA_DESCRIPTOR_LENGTH
            || read_within(object, record.end(), DATA_DESCRIPTOR_MAGIC_LENGTH)?.is_none())
    {
        return rejected(entry, Rejection::CutShort);
    }
    Ok(LocalParse::Accepted { entry, record })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Telling {
    ForAHeader,
    Nothing,
    AgainstOne,
}

impl Telling {
    const fn of(field: u16, is_one_a_header_has: bool) -> Self {
        match (field, is_one_a_header_has) {
            (0, _) => Self::Nothing,
            (_, true) => Self::ForAHeader,
            (_, false) => Self::AgainstOne,
        }
    }
}

pub fn reads_as_a_local_header(object: &ItsStartHeld<'_>) -> bool {
    let bytes = object.start.as_slice();
    if bytes.len() < METHOD_ENDS_AT || !bytes.starts_with(&LOCAL_HEADER_MAGIC) {
        return false;
    }
    let fields = Fields::of(bytes);
    let (version, flags, method) = (fields.u16_at(4), fields.u16_at(6), fields.u16_at(8));
    let is_a_method = METHODS_DEFINED
        .iter()
        .any(|(first, last)| (*first..=*last).contains(&method));
    let told_by = [
        Telling::of(version, VERSIONS_NEEDED.contains(&(version & VERSION_MASK))),
        Telling::of(flags, flags & FLAGS_OF_NO_MEANING == 0),
        Telling::of(method, is_a_method),
        what_its_name_tells(bytes, usize::from(fields.u16_at(26))),
        what_stored_sizes_tell(&fields, method),
    ];
    let telling = |wanted| told_by.iter().filter(|told| **told == wanted).count();
    telling(Telling::ForAHeader) >= FIELDS_THAT_TELL_A_HEADER
        && telling(Telling::AgainstOne) <= FIELDS_THAT_MAY_BE_DAMAGED
}

pub fn no_program_reads(object: &ItsStartHeld<'_>) -> bool {
    !reads_as_a_local_header(object) && !is_of_a_method_read_without_a_directory(object)
}

fn is_of_a_method_read_without_a_directory(object: &ItsStartHeld<'_>) -> bool {
    object.start.len() >= METHOD_ENDS_AT
        && METHODS_READ_WITHOUT_A_DIRECTORY.contains(&Fields::of(&object.start).u16_at(8))
}

pub fn tells_of_a_member_debar_only_names(object: &ItsStartHeld<'_>) -> bool {
    let fields = Fields::of(&object.start);
    fields.u16_at(6) & ENCRYPTED != 0 || !METHODS_DECODED.contains(&fields.u16_at(8))
}

pub fn read_by_a_program_that_checks_few_fields(object: &ItsStartHeld<'_>) -> Option<ListedMember> {
    let fixed_length = usize::try_from(LOCAL_HEADER_LENGTH).unwrap_or(usize::MAX);
    let fixed = object.start.get(..fixed_length)?;
    if !is_of_a_method_read_without_a_directory(object) {
        return None;
    }
    let fields = Fields::of(fixed);
    let (method, flags) = (fields.u16_at(8), fields.u16_at(6));
    let data_at = LOCAL_HEADER_LENGTH
        .saturating_add(u64::from(fields.u16_at(26)))
        .saturating_add(u64::from(fields.u16_at(28)));
    let left = object.length().checked_sub(data_at)?;
    let (told, real) = (u64::from(fields.u32_at(18)), u64::from(fields.u32_at(22)));
    let packed = if flags & SIZES_IN_A_DATA_DESCRIPTOR != 0 {
        left
    } else {
        told.min(left)
    };
    (packed > 0).then_some(ListedMember {
        starts_at: data_at,
        length: packed,
        told: ToldByItsListing {
            compressed_size: packed,
            real_size: if method == STORED { packed } else { real },
            method,
            read_as: ReadAs::DataAlone {
                flags,
                if_it_fails: IfItFails::NothingIsNamed,
            },
        },
    })
}

fn what_its_name_tells(header: &[u8], length: usize) -> Telling {
    let fixed_length = usize::try_from(LOCAL_HEADER_LENGTH).unwrap_or(usize::MAX);
    let Some((_, after)) = header.split_at_checked(fixed_length) else {
        return Telling::Nothing;
    };
    let name = after.get(..length.min(after.len())).unwrap_or_default();
    if !PATH_LENGTHS.contains(&length) || name.contains(&0) {
        Telling::AgainstOne
    } else if name.iter().all(|byte| *byte >= b' ') {
        Telling::ForAHeader
    } else {
        Telling::Nothing
    }
}

fn what_stored_sizes_tell(fields: &Fields<'_>, method: u16) -> Telling {
    let (compressed, real) = (fields.u32_at(18), fields.u32_at(22));
    if method == 0 && compressed != 0 && compressed == real {
        Telling::ForAHeader
    } else {
        Telling::Nothing
    }
}

pub fn holds_nothing(record: &Record, object: &dyn ObjectBytes) -> Result<bool, InputError> {
    holds_nothing_as_told(
        object,
        record.data_offset(),
        record.sizes(),
        record.method,
        record.flags,
    )
}

pub fn holds_nothing_as_told(
    object: &dyn ObjectBytes,
    data_at: u64,
    sizes: DeclaredSizes,
    method: u16,
    flags: u16,
) -> Result<bool, InputError> {
    if sizes.real != 0 {
        return Ok(false);
    }
    if sizes.compressed == 0 {
        return nothing_lies_at(object, data_at, flags);
    }
    let longest = NOTHING_COMPRESSED
        .iter()
        .map(|nothing| nothing.data.length())
        .max()
        .unwrap_or(0);
    if flags & ENCRYPTED != 0 {
        return Ok(sizes.compressed <= ENCRYPTION_HEADER_LENGTH.saturating_add(longest));
    }
    if sizes.compressed > longest {
        return Ok(false);
    }
    let Some(mut data) = read_within(object, data_at, sizes.compressed)? else {
        return Ok(false);
    };
    if method == BZIP2
        && let Some(level) = data.get_mut(BZIP2_LEVEL_AT)
    {
        *level = b'9';
    }
    Ok(NOTHING_COMPRESSED
        .iter()
        .any(|nothing| nothing.methods.contains(&method) && nothing.data == data))
}

fn nothing_lies_at(object: &dyn ObjectBytes, data_at: u64, flags: u16) -> Result<bool, InputError> {
    let after = read_within(object, data_at, START_OF_EVERY_MAGIC.as_slice().length())?;
    if after.is_none_or(|after| after == START_OF_EVERY_MAGIC) {
        return Ok(true);
    }
    let sizes_follow = flags & SIZES_IN_A_DATA_DESCRIPTOR != 0;
    Ok(sizes_follow
        && read_within(object, data_at, DATA_DESCRIPTOR_LENGTH)?
            .is_some_and(|descriptor| descriptor.iter().all(|byte| *byte == 0)))
}

pub enum CentralParse {
    EndOfDirectory,
    EndAfter(ContainerEntry),
    Record {
        entry: ContainerEntry,
        local_header_offset: u64,
        sizes: DeclaredSizes,
        sizes_wherever_told: Option<DeclaredSizes>,
        length: u64,
    },
}

pub fn central_record_at(
    object: &dyn ObjectBytes,
    at: u64,
    position: u64,
) -> Result<CentralParse, InputError> {
    let Some(fixed) = read_within(object, at, CENTRAL_HEADER_LENGTH)? else {
        return Ok(CentralParse::EndOfDirectory);
    };
    if fixed.get(..4) != Some(CENTRAL_HEADER_MAGIC.as_slice()) {
        return Ok(CentralParse::EndOfDirectory);
    }
    let fields = Fields::of(&fixed);
    let name_length = u64::from(fields.u16_at(28));
    let extra_length = u64::from(fields.u16_at(30));
    let comment_length = u64::from(fields.u16_at(32));
    let length = object.length();
    let name_at = at.saturating_add(CENTRAL_HEADER_LENGTH);
    if length <= name_at.saturating_add(name_length) {
        return Ok(CentralParse::EndOfDirectory);
    }
    let sizes = DeclaredSizes {
        compressed: u64::from(fields.u32_at(20)),
        real: u64::from(fields.u32_at(24)),
    };
    let entry = ContainerEntry {
        name: Some(tested_name(object, name_at, name_length)?),
        compressed_size: sizes.compressed,
        real_size: sizes.real,
        encrypted: fields.u16_at(8) & ENCRYPTED != 0,
        position,
        stated_check: Some(fields.u32_at(16)),
    };
    let after_name = name_at.saturating_add(name_length);
    if length <= after_name.saturating_add(extra_length) {
        return Ok(CentralParse::EndAfter(entry));
    }
    let after_extra = after_name.saturating_add(extra_length);
    if length < after_extra.saturating_add(comment_length) {
        return Ok(CentralParse::EndAfter(entry));
    }
    Ok(CentralParse::Record {
        entry,
        local_header_offset: u64::from(fields.u32_at(42)),
        sizes,
        sizes_wherever_told: told_by_a_central_record(object, at, &fields)?.sizes,
        length: CENTRAL_HEADER_LENGTH
            .saturating_add(name_length)
            .saturating_add(extra_length)
            .saturating_add(comment_length),
    })
}

pub fn alike_but_for_separators(one: &[u8], other: &[u8]) -> bool {
    let as_one_separator = |byte: &u8| if *byte == b'\\' { b'/' } else { *byte };
    one.iter()
        .map(as_one_separator)
        .eq(other.iter().map(as_one_separator))
}

fn tested_name(
    object: &dyn ObjectBytes,
    name_at: u64,
    name_length: u64,
) -> Result<Vec<u8>, InputError> {
    let tested_length = name_length.min(LONGEST_NAME_TESTED);
    let mut name = read_within(object, name_at, tested_length)?.unwrap_or_default();
    if let Some(end) = name.iter().position(|byte| *byte == 0) {
        name.truncate(end);
    }
    Ok(name)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::io::Write as _;

    use flate2::Compression;
    use flate2::write::DeflateEncoder;

    use super::*;

    fn said_to_hold_nothing(method: u16, encrypted: bool, data: &[u8]) -> bool {
        let record = Record {
            compressed_size: u64::try_from(data.len()).unwrap(),
            method,
            flags: if encrypted { ENCRYPTED } else { 0 },
            encrypted,
            ..Record::UNREAD
        };
        holds_nothing(&record, &[data, b"PK"].concat().as_slice()).unwrap()
    }

    fn deflated(content: &[u8], flushed: bool) -> Vec<u8> {
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::best());
        encoder.write_all(content).unwrap();
        if flushed {
            encoder.flush().unwrap();
        }
        encoder.finish().unwrap()
    }

    #[test]
    fn an_entry_said_to_be_empty_holds_nothing_only_where_its_data_says_so_too() {
        for flushed in [false, true] {
            let nothing = deflated(b"", flushed);
            assert!(
                said_to_hold_nothing(DEFLATED, false, &nothing),
                "{nothing:x?}"
            );
            assert!(said_to_hold_nothing(DEFLATED_64, false, &nothing));
        }
        let in_empty_stored_blocks: [&[u8]; 2] = [
            b"\x01\x00\x00\xff\xff",
            b"\x00\x00\x00\xff\xff\x01\x00\x00\xff\xff",
        ];
        for nothing in in_empty_stored_blocks {
            assert!(said_to_hold_nothing(DEFLATED, false, nothing));
        }
        let nothing_in_bzip2 = b"BZh9\x17\x72\x45\x38\x50\x90\0\0\0\0";
        assert!(said_to_hold_nothing(BZIP2, false, nothing_in_bzip2));
        assert!(said_to_hold_nothing(STORED, false, b""));
        assert!(said_to_hold_nothing(STORED, true, &[7; 12]));

        assert!(!said_to_hold_nothing(
            DEFLATED,
            false,
            &deflated(b"ten bytes!", false)
        ));
        assert!(!said_to_hold_nothing(STORED, false, b"ten bytes!"));
        assert!(!said_to_hold_nothing(BZIP2, false, b"BZh91AY&SY1234"));
        assert!(!said_to_hold_nothing(STORED, true, &[7; 40]));
    }
}
