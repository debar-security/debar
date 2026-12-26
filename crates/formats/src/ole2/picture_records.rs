use crate::little_endian::Fields;

pub const RECORD_HEADER_BYTES: usize = 8;
pub const BYTES_SEEN_OF_A_RECORD: usize = 512;
pub const HIGH_BYTE_OF_A_PICTURES_KIND: u8 = 0xf0;
pub const HIGH_BYTE_OF_THE_KIND_AT: usize = 3;
const FIRST_PICTURE_KIND: u16 = 0xf018;
const LAST_PICTURE_KIND: u16 = 0xf0ff;
const STORE_ENTRY_KIND: u16 = 0xf007;
const METAFILE_KINDS: [u16; 3] = [0xf01a, 0xf01b, 0xf01c];
const METAFILE_INSTANCES: [u16; 6] = [0x3d4, 0x3d5, 0x216, 0x217, 0x542, 0x543];
const IDENTIFIER_BYTES: usize = 16;
const METAFILE_HEADER_BYTES: usize = 34;
const COMPRESSED_LENGTH_AT: usize = 28;
const COMPRESSION_AT: usize = 32;
const FILTER_AT: usize = 33;
const DEFLATED: u8 = 0;
const STORED: u8 = 0xfe;
const NO_FILTER: u8 = 0xfe;
const ZLIB_MARK_BYTES: usize = 2;
const DEFLATE_METHOD: u8 = 8;
const LARGEST_WINDOW_NUMBER: u8 = 7;
const ZLIB_CHECK: u16 = 31;
const ENTRY_VERSION: u16 = 2;
const ENTRY_BYTES: usize = 36;
const ENTRY_KIND_ON_WINDOWS_AT: usize = 0;
const ENTRY_KIND_ON_MACINTOSH_AT: usize = 1;
const ENTRY_PICTURE_BYTES_AT: usize = 20;
const ENTRY_REFERENCES_AT: usize = 24;
const ENTRY_DELAYED_TO_AT: usize = 28;
const ENTRY_NAME_BYTES_AT: usize = 33;
const NOT_DELAYED: u32 = u32::MAX;
const ALTERNATE_INSTANCE_BYTES: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompressedMetafile {
    pub data_at: usize,
    pub declared_length: u32,
    pub declared_compressed_length: u32,
    pub is_stated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Metafile {
    pub ends_at: u64,
    pub where_its_instance_puts_it: Option<CompressedMetafile>,
    pub at_the_other_place: Option<CompressedMetafile>,
    form: Form,
    instance_is_known: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    Deflated,
    SaidToBeDeflated,
    Stored,
    Empty,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PictureOfAnEntry {
    LiesAt(usize),
    IsDelayedTo(u32),
    IsNowhere,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BehindAMetafile {
    AnAlternate(CompressedMetafile),
    AnAlternateThatIsNotDeflated,
    NoPicture,
}

struct RecordHeader {
    version: u16,
    instance: u16,
    kind: u16,
    length: u32,
}

struct PlaceForAMetafile<'b> {
    data_at: usize,
    header: Fields<'b>,
    compression: u8,
    filter: u8,
    starts_as_zlib: bool,
}

impl RecordHeader {
    fn of(record: &[u8]) -> Option<Self> {
        let fields = Fields::of(record.get(..RECORD_HEADER_BYTES)?);
        let version_and_instance = fields.u16_at(0);
        Some(Self {
            version: version_and_instance & 0xf,
            instance: version_and_instance >> 4,
            kind: fields.u16_at(2),
            length: fields.u32_at(4),
        })
    }
}

impl<'b> PlaceForAMetafile<'b> {
    fn behind(bytes: &'b [u8], header_at: usize) -> Option<Self> {
        let data_at = header_at.checked_add(METAFILE_HEADER_BYTES)?;
        let header = bytes.get(header_at..data_at)?;
        let mark_end = data_at.saturating_add(ZLIB_MARK_BYTES);
        Some(Self {
            data_at,
            compression: header.get(COMPRESSION_AT).copied()?,
            filter: header.get(FILTER_AT).copied()?,
            header: Fields::of(header),
            starts_as_zlib: bytes.get(data_at..mark_end).is_some_and(starts_as_zlib),
        })
    }

    const fn is_said_to_be_deflated(&self) -> bool {
        self.compression == DEFLATED && self.filter == NO_FILTER
    }

    fn compressed(&self, is_stated: bool) -> CompressedMetafile {
        CompressedMetafile {
            data_at: self.data_at,
            declared_length: self.header.u32_at(0),
            declared_compressed_length: self.header.u32_at(COMPRESSED_LENGTH_AT),
            is_stated,
        }
    }

    fn form(&self) -> Form {
        let is_empty = self.header.u32_at(0) == 0 && self.header.u32_at(COMPRESSED_LENGTH_AT) == 0;
        match (self.starts_as_zlib, self.compression) {
            (true, _) => Form::Deflated,
            (false, STORED) => Form::Stored,
            (false, _) if is_empty => Form::Empty,
            (false, _) if self.is_said_to_be_deflated() => Form::SaidToBeDeflated,
            (false, _) => Form::Unknown,
        }
    }
}

impl Metafile {
    pub fn of(record: &[u8]) -> Option<Self> {
        let header = RecordHeader::of(record)?;
        if !METAFILE_KINDS.contains(&header.kind) {
            return None;
        }
        let behind_one = RECORD_HEADER_BYTES.saturating_add(IDENTIFIER_BYTES);
        let behind_two = behind_one.saturating_add(IDENTIFIER_BYTES);
        let (its_own, the_other) = if has_a_second_identifier(header.instance) {
            (behind_two, behind_one)
        } else {
            (behind_one, behind_two)
        };
        let instance_is_known = METAFILE_INSTANCES.contains(&header.instance);
        let is_stated = |place: &PlaceForAMetafile<'_>| {
            place.is_said_to_be_deflated() || (instance_is_known && place.compression != STORED)
        };
        let its_own = PlaceForAMetafile::behind(record, its_own);
        let the_other = PlaceForAMetafile::behind(record, the_other);
        let form = its_own
            .as_ref()
            .map_or(Form::Unknown, PlaceForAMetafile::form);
        let is_settled = matches!(form, Form::Deflated | Form::Stored);
        Some(Self {
            ends_at: u64::from(header.length)
                .saturating_add(u64::try_from(RECORD_HEADER_BYTES).unwrap_or(u64::MAX)),
            where_its_instance_puts_it: its_own
                .filter(|place| place.starts_as_zlib)
                .map(|place| place.compressed(is_stated(&place))),
            at_the_other_place: the_other
                .filter(|place| place.starts_as_zlib)
                .map(|place| place.compressed(!is_settled && is_stated(&place))),
            form,
            instance_is_known,
        })
    }

    pub fn is_deflated_data_that_is_not_there(&self) -> bool {
        self.instance_is_known
            && self.form == Form::SaidToBeDeflated
            && self.at_the_other_place.is_none()
    }

    fn can_be_followed(&self) -> bool {
        let is_one_of_them = |found: &CompressedMetafile| found.is_stated;
        self.where_its_instance_puts_it
            .as_ref()
            .is_some_and(is_one_of_them)
            || self.at_the_other_place.as_ref().is_some_and(is_one_of_them)
            || matches!(self.form, Form::Stored | Form::Empty)
            || (self.form == Form::Deflated && self.instance_is_known)
    }
}

pub fn what_lies_behind_a_metafile(rest_of_its_record: &[u8]) -> BehindAMetafile {
    let instance = Fields::of(rest_of_its_record).u16_at(0);
    if !METAFILE_INSTANCES.contains(&instance) {
        return BehindAMetafile::NoPicture;
    }
    let identifiers = if has_a_second_identifier(instance) {
        IDENTIFIER_BYTES
    } else {
        0
    };
    let header_at = ALTERNATE_INSTANCE_BYTES.saturating_add(identifiers);
    PlaceForAMetafile::behind(rest_of_its_record, header_at).map_or(
        BehindAMetafile::NoPicture,
        |place| match place.form() {
            Form::Deflated => {
                BehindAMetafile::AnAlternate(place.compressed(place.compression != STORED))
            }
            Form::Stored | Form::Empty => BehindAMetafile::AnAlternateThatIsNotDeflated,
            Form::SaidToBeDeflated | Form::Unknown => BehindAMetafile::NoPicture,
        },
    )
}

pub fn picture_of_an_entry(record: &[u8]) -> Option<PictureOfAnEntry> {
    let header = RecordHeader::of(record)?;
    if header.kind != STORE_ENTRY_KIND || header.version != ENTRY_VERSION || header.instance == 0 {
        return None;
    }
    let body = record.get(RECORD_HEADER_BYTES..RECORD_HEADER_BYTES.saturating_add(ENTRY_BYTES))?;
    let is_its_kind = |at: usize| {
        body.get(at)
            .is_some_and(|kind| u16::from(*kind) == header.instance)
    };
    if !is_its_kind(ENTRY_KIND_ON_WINDOWS_AT) && !is_its_kind(ENTRY_KIND_ON_MACINTOSH_AT) {
        return None;
    }
    let fields = Fields::of(body);
    if fields.u32_at(ENTRY_PICTURE_BYTES_AT) == 0 || fields.u32_at(ENTRY_REFERENCES_AT) == 0 {
        return None;
    }
    let name = body
        .get(ENTRY_NAME_BYTES_AT)
        .copied()
        .map_or(0, usize::from);
    let behind_the_name = ENTRY_BYTES.saturating_add(name);
    let holds_the_picture = usize::try_from(header.length).unwrap_or(usize::MAX) > behind_the_name;
    let delayed_to = fields.u32_at(ENTRY_DELAYED_TO_AT);
    Some(if holds_the_picture {
        PictureOfAnEntry::LiesAt(RECORD_HEADER_BYTES.saturating_add(behind_the_name))
    } else if delayed_to == NOT_DELAYED {
        PictureOfAnEntry::IsNowhere
    } else {
        PictureOfAnEntry::IsDelayedTo(delayed_to)
    })
}

pub fn a_picture_can_be_followed_at(record: &[u8]) -> bool {
    match Metafile::of(record) {
        Some(metafile) => metafile.can_be_followed(),
        None => RecordHeader::of(record)
            .is_some_and(|header| (FIRST_PICTURE_KIND..=LAST_PICTURE_KIND).contains(&header.kind)),
    }
}

const fn has_a_second_identifier(instance: u16) -> bool {
    instance & 1 == 1
}

fn starts_as_zlib(mark: &[u8]) -> bool {
    let &[method_and_window, flags] = mark else {
        return false;
    };
    method_and_window & 0xf == DEFLATE_METHOD
        && method_and_window >> 4 <= LARGEST_WINDOW_NUMBER
        && u16::from_be_bytes([method_and_window, flags]).is_multiple_of(ZLIB_CHECK)
}

#[cfg(test)]
mod tests;
