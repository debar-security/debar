use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::ContentOwed;
use crate::little_endian::{Fields, read_within};
use crate::module::ToldOfItsContent;
use crate::object::Object;
use crate::zip::directories::SIZE_IN_A_ZIP64_FIELD;
use crate::zip::headers::{
    DATA_DESCRIPTOR_MAGIC, ENCRYPTED, LOCAL_HEADER_LENGTH, Record, SIZES_IN_A_DATA_DESCRIPTOR,
};

const ANOTHER_ENCRYPTION: u16 = 0x0040;
const HALF_OF_A_CHECK: u32 = 16;
const BYTES_OF_A_MARKED_DESCRIPTOR_WITH_WIDE_SIZES: u64 = 24;

pub const FLAGS_ENCRYPTED_DATA_GOES_BY: u16 = ENCRYPTED | ANOTHER_ENCRYPTION;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Content {
    pub check: u32,
    pub length: u64,
}

#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub struct BorneOut(());

impl BorneOut {
    pub fn settles(self, owed: Option<ContentOwed>) {
        let Self(()) = self;
        if let Some(owed) = owed {
            owed.settled_by_the_scan();
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct DataOfAMember {
    pub at: u64,
    pub packed: u64,
    pub real: u64,
}

pub struct EveryStatement {
    each: Vec<ToldOfItsContent>,
    some_is_not_understood: bool,
}

impl EveryStatement {
    pub fn of_a_member(
        record: &Record,
        archive: &Object<'_>,
        told_by_its_listing: Option<ToldOfItsContent>,
    ) -> Result<Self, InputError> {
        let mut every = Self {
            each: Vec::new(),
            some_is_not_understood: false,
        };
        if record.header_length > 0 {
            let header =
                read_within(archive, record.offset, LOCAL_HEADER_LENGTH)?.unwrap_or_default();
            let local = Fields::of(&header);
            let data = DataOfAMember {
                at: record.data_offset(),
                packed: record.compressed_size,
                real: record.real_size,
            };
            every = Self::in_its_header(&local, data);
            if told_by_its_listing.is_none() {
                every.and_behind_its_data(&local, data, archive)?;
            }
        }
        every.some_is_not_understood |= record.flags & ANOTHER_ENCRYPTION != 0;
        every.each.extend(told_by_its_listing);
        Ok(every)
    }

    pub fn beside_its_data(
        local: &Fields<'_>,
        data: DataOfAMember,
        archive: &Object<'_>,
    ) -> Result<Self, InputError> {
        let mut every = Self::in_its_header(local, data);
        every.and_behind_its_data(local, data, archive)?;
        Ok(every)
    }

    fn in_its_header(local: &Fields<'_>, data: DataOfAMember) -> Self {
        let follows_the_data = follows_the_data(local);
        let modified_at = local.u16_at(10);
        let untold = [0, u32::from(modified_at) << HALF_OF_A_CHECK];
        Self {
            each: vec![ToldOfItsContent {
                check: Some(local.u32_at(14))
                    .filter(|check| !follows_the_data || !untold.contains(check)),
                real_size: match local.u32_at(22) {
                    0 if follows_the_data => data.real,
                    SIZE_IN_A_ZIP64_FIELD => data.real,
                    told => u64::from(told),
                },
                modified_at,
            }],
            some_is_not_understood: local.u16_at(6) & ANOTHER_ENCRYPTION != 0,
        }
    }

    fn and_behind_its_data(
        &mut self,
        local: &Fields<'_>,
        data: DataOfAMember,
        archive: &Object<'_>,
    ) -> Result<(), InputError> {
        if follows_the_data(local) {
            let behind = told_behind(data, archive)?;
            self.some_is_not_understood |= behind.is_empty();
            self.each
                .extend(behind.into_iter().map(|content| ToldOfItsContent {
                    check: Some(content.check),
                    real_size: content.length,
                    modified_at: local.u16_at(10),
                }));
        }
        Ok(())
    }

    pub fn each(&self) -> &[ToldOfItsContent] {
        &self.each
    }

    pub const fn some_is_not_understood(&self) -> bool {
        self.some_is_not_understood
    }

    pub fn the_one_content_told(&self) -> Option<Content> {
        let told = self.each.iter().find_map(|told| {
            told.check.map(|check| Content {
                check,
                length: told.real_size,
            })
        })?;
        (!self.some_is_not_understood && self.each.iter().all(|other| other.tells_of(told)))
            .then_some(told)
    }

    pub fn borne_out_by(&self, content: Content) -> Option<BorneOut> {
        (self.the_one_content_told() == Some(content)).then_some(BorneOut(()))
    }
}

fn follows_the_data(local: &Fields<'_>) -> bool {
    local.u16_at(6) & SIZES_IN_A_DATA_DESCRIPTOR != 0
}

impl ToldOfItsContent {
    fn tells_of(self, content: Content) -> bool {
        self.real_size == content.length && self.check.is_none_or(|check| check == content.check)
    }
}

fn told_behind(data: DataOfAMember, archive: &Object<'_>) -> Result<Vec<Content>, InputError> {
    let at = data.at.saturating_add(data.packed);
    let length = archive
        .length()
        .saturating_sub(at)
        .min(BYTES_OF_A_MARKED_DESCRIPTOR_WITH_WIDE_SIZES);
    let behind = read_within(archive, at, length)?.unwrap_or_default();
    let past_its_mark = behind.strip_prefix(DATA_DESCRIPTOR_MAGIC.as_slice());
    Ok([Some(behind.as_slice()), past_its_mark]
        .into_iter()
        .flatten()
        .filter_map(|told| told_in_a_descriptor(told, data))
        .collect())
}

fn told_in_a_descriptor(told: &[u8], data: DataOfAMember) -> Option<Content> {
    let (check, sizes) = told.split_first_chunk::<4>()?;
    let in_four_bytes = sizes
        .first_chunk::<8>()
        .map(|sizes| Fields::of(sizes))
        .map(|sizes| (u64::from(sizes.u32_at(0)), u64::from(sizes.u32_at(4))));
    let in_eight_bytes = sizes
        .first_chunk::<16>()
        .map(|sizes| Fields::of(sizes))
        .map(|sizes| (sizes.u64_at(0), sizes.u64_at(8)));
    let told: Vec<u64> = [in_four_bytes, in_eight_bytes]
        .into_iter()
        .flatten()
        .filter(|(packed, _)| *packed == data.packed)
        .map(|(_, real)| real)
        .collect();
    told.iter()
        .find(|real| **real == data.real)
        .or_else(|| told.first())
        .map(|real| Content {
            check: u32::from_le_bytes(*check),
            length: *real,
        })
}
