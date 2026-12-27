use debar_platform::input::{InputError, ObjectBytes};

use crate::little_endian::{Fields, read_within};
use crate::module::ToldOfItsContent;
use crate::object::Object;
use crate::zip::carried_data::data_of_a_header_at;
use crate::zip::directories::{SIZE_IN_A_ZIP64_FIELD, as_offset, charge_searched};
use crate::zip::headers::{
    DATA_DESCRIPTOR_MAGIC, ENCRYPTED, LOCAL_HEADER_LENGTH, LOCAL_HEADER_MAGIC, Record,
    SIZES_IN_A_DATA_DESCRIPTOR,
};

const ANOTHER_ENCRYPTION: u16 = 0x0040;
const FIELDS_ENCRYPTED: u16 = 0x2000;
const NOT_UNDERSTOOD: u16 = ANOTHER_ENCRYPTION | FIELDS_ENCRYPTED;
const HALF_OF_A_CHECK: u32 = 16;
const BYTES_OF_A_MARKED_DESCRIPTOR_WITH_WIDE_SIZES: u64 = 24;

pub const FLAGS_ENCRYPTED_DATA_GOES_BY: u16 = ENCRYPTED | NOT_UNDERSTOOD;

pub const fn is_understood_with(flags: u16) -> bool {
    flags & NOT_UNDERSTOOD == 0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Content {
    pub check: u32,
    pub length: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct DataOfAMember {
    pub at: u64,
    pub packed: u64,
    pub real: u64,
}

pub struct EveryStatement {
    each: Vec<ToldOfItsContent>,
    by_listings: Vec<ToldOfItsContent>,
}

impl EveryStatement {
    pub fn by_listings(&self) -> &[ToldOfItsContent] {
        &self.by_listings
    }

    pub fn a_member_is_judged_by(
        record: &Record,
        archive: &Object<'_>,
        told_by_listings: Option<&[ToldOfItsContent]>,
    ) -> Result<Self, InputError> {
        if record.header_length == 0 {
            return Ok(Self::of_data_alone(
                record.flags,
                told_by_listings.unwrap_or_default(),
            ));
        }
        let header = read_within(archive, record.offset, LOCAL_HEADER_LENGTH)?.unwrap_or_default();
        let local = Fields::of(&header);
        let data = DataOfAMember {
            at: record.data_offset(),
            packed: record.compressed_size,
            real: record.real_size,
        };
        let Some(told) = told_by_listings else {
            return Self::in_its_header_and_behind_its_data(&local, data, archive);
        };
        let mut each = vec![told_in_a_header(&local, data)];
        each.extend(told_in_other_headers_of(data, &local, archive)?);
        Ok(Self {
            each,
            by_listings: told.to_vec(),
        })
    }

    pub fn in_its_header_and_its_listing(
        local: &Fields<'_>,
        data: DataOfAMember,
        told_by_its_listing: ToldOfItsContent,
    ) -> Self {
        Self {
            each: vec![told_in_a_header(local, data), told_by_its_listing],
            by_listings: Vec::new(),
        }
    }

    pub fn in_its_header_and_behind_its_data(
        local: &Fields<'_>,
        data: DataOfAMember,
        archive: &Object<'_>,
    ) -> Result<Self, InputError> {
        let in_its_header = told_in_a_header(local, data);
        let mut each = vec![in_its_header];
        let is_owed = follows_the_data(local);
        let behind = told_behind(data, is_owed, archive)?;
        if is_owed && behind.is_empty() {
            each.push(ToldOfItsContent {
                check: None,
                real_size: data.real,
                is_understood: false,
                ..in_its_header
            });
        }
        each.extend(behind.into_iter().map(|content| ToldOfItsContent {
            check: Some(content.check),
            real_size: content.length,
            ..in_its_header
        }));
        each.extend(told_in_other_headers_of(data, local, archive)?);
        Ok(Self {
            each,
            by_listings: Vec::new(),
        })
    }

    fn of_data_alone(flags: u16, told_by_listings: &[ToldOfItsContent]) -> Self {
        Self {
            each: Vec::new(),
            by_listings: told_by_listings
                .iter()
                .map(|told| ToldOfItsContent {
                    is_understood: told.is_understood && is_understood_with(flags),
                    ..*told
                })
                .collect(),
        }
    }

    pub fn each(&self) -> &[ToldOfItsContent] {
        &self.each
    }

    pub fn the_one_content_told(&self) -> Option<Content> {
        let told = self.each.iter().find_map(|told| {
            told.check.map(|check| Content {
                check,
                length: told.real_size,
            })
        })?;
        self.each
            .iter()
            .all(|other| other.tells_of(told))
            .then_some(told)
    }
}

fn told_in_a_header(local: &Fields<'_>, data: DataOfAMember) -> ToldOfItsContent {
    let follows_the_data = follows_the_data(local);
    let modified_at = local.u16_at(10);
    let untold = [0, u32::from(modified_at) << HALF_OF_A_CHECK];
    ToldOfItsContent {
        check: Some(local.u32_at(14)).filter(|check| !follows_the_data || !untold.contains(check)),
        real_size: match local.u32_at(22) {
            0 if follows_the_data => data.real,
            SIZE_IN_A_ZIP64_FIELD => data.real,
            told => u64::from(told),
        },
        modified_at: [modified_at; 2],
        is_understood: is_understood_with(local.u16_at(6)),
    }
}

fn follows_the_data(local: &Fields<'_>) -> bool {
    local.u16_at(6) & SIZES_IN_A_DATA_DESCRIPTOR != 0
}

impl ToldOfItsContent {
    pub(super) fn bytes_that_may_check_a_password(self) -> [u8; 2] {
        self.modified_at.map(|at| {
            let [_, last] = at.to_le_bytes();
            last
        })
    }

    pub(super) fn tells_more_than_a_length(self) -> bool {
        self.check.is_some() || !self.is_understood
    }

    pub(super) fn tells_of(self, content: Content) -> bool {
        self.is_understood
            && self.real_size == content.length
            && self.check.is_none_or(|check| check == content.check)
    }
}

fn told_in_other_headers_of(
    data: DataOfAMember,
    local: &Fields<'_>,
    archive: &Object<'_>,
) -> Result<Vec<ToldOfItsContent>, InputError> {
    let between = data_of_a_header_at(0, local).saturating_sub(LOCAL_HEADER_LENGTH);
    let from = data.at.saturating_sub(between);
    if between < LOCAL_HEADER_MAGIC.as_slice().length() {
        return Ok(Vec::new());
    }
    charge_searched(archive, between)?;
    let names_and_fields = read_within(archive, from, between)?.unwrap_or_default();
    Ok(
        memchr::memmem::find_iter(&names_and_fields, &LOCAL_HEADER_MAGIC)
            .filter_map(|at| names_and_fields.get(at..).zip(Some(at)))
            .map(|(rest, at)| {
                let header: [u8; 30] = rest.first_chunk().copied().unwrap_or([0; 30]);
                let another = Fields::of(&header);
                let its_data_at = data_of_a_header_at(from.saturating_add(as_offset(at)), &another);
                let told = told_in_a_header(&another, data);
                ToldOfItsContent {
                    is_understood: told.is_understood
                        && rest.len() >= header.len()
                        && its_data_at == data.at,
                    ..told
                }
            })
            .collect(),
    )
}

fn told_behind(
    data: DataOfAMember,
    is_owed: bool,
    archive: &Object<'_>,
) -> Result<Vec<Content>, InputError> {
    let at = data.at.saturating_add(data.packed);
    let length = archive
        .length()
        .saturating_sub(at)
        .min(BYTES_OF_A_MARKED_DESCRIPTOR_WITH_WIDE_SIZES);
    let behind = read_within(archive, at, length)?.unwrap_or_default();
    let past_its_mark = behind.strip_prefix(DATA_DESCRIPTOR_MAGIC.as_slice());
    Ok([is_owed.then_some(behind.as_slice()), past_its_mark]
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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use debar_matching::WorkMeter;

    use super::*;
    use crate::zip::proof::Proof;

    const CONTENT: Content = Content {
        check: 0x1234_5678,
        length: 9,
    };
    const DATA: DataOfAMember = DataOfAMember {
        at: 0,
        packed: 21,
        real: CONTENT.length,
    };

    fn borne_out_by_the_content(every: &EveryStatement) -> bool {
        Proof::of(every).borne_out_with(CONTENT).is_some()
    }

    fn header_telling(check: u32, length: u32) -> Vec<u8> {
        [
            &b"PK\x03\x04\x14\x00\x01\x00\x08\x00\x21\x6b\x21\x00"[..],
            &check.to_le_bytes(),
            &[21, 0, 0, 0],
            &length.to_le_bytes(),
            &[1, 0, 0, 0],
        ]
        .concat()
    }

    #[test]
    fn a_member_is_judged_by_every_header_and_descriptor_that_tells_of_its_data() {
        let another = [header_telling(CONTENT.check ^ 1, 9), b"n".to_vec()].concat();
        let extra = u8::try_from(another.len()).unwrap();
        let mut around = header_telling(CONTENT.check, 9);
        around[6] = 1;
        around[28] = extra;
        around.push(b'm');
        let data_at = around.len() + another.len();
        let behind = [
            DATA_DESCRIPTOR_MAGIC.as_slice(),
            &(CONTENT.check ^ 2).to_le_bytes(),
            &21u32.to_le_bytes(),
            &9u32.to_le_bytes(),
        ]
        .concat();
        let file = [around, another, vec![0; 21], behind].concat();
        let record = Record {
            header_length: u64::try_from(data_at).unwrap(),
            compressed_size: 21,
            real_size: 9,
            flags: 1,
            encrypted: true,
            ..Record::UNREAD
        };
        let archive = Object::held(file, WorkMeter::unlimited());
        let every = EveryStatement::a_member_is_judged_by(&record, &archive, None).unwrap();
        let checks: Vec<_> = every.each().iter().map(|told| told.check).collect();
        assert_eq!(checks, [0, 2, 1].map(|turned| Some(CONTENT.check ^ turned)));
        assert!(!borne_out_by_the_content(&every));
    }

    #[test]
    fn a_listing_is_borne_out_only_where_its_header_tells_the_same() {
        let listing = ToldOfItsContent {
            check: Some(CONTENT.check),
            real_size: CONTENT.length,
            modified_at: [0; 2],
            is_understood: true,
        };
        for (told_in_the_header, is_borne_out) in
            [(CONTENT.check, true), (CONTENT.check ^ 1, false)]
        {
            let header = [header_telling(told_in_the_header, 9), b"n".to_vec()].concat();
            let record = Record {
                header_length: u64::try_from(header.len()).unwrap(),
                compressed_size: 21,
                real_size: 9,
                flags: 1,
                encrypted: true,
                ..Record::UNREAD
            };
            let archive = Object::held([header, vec![0; 21]].concat(), WorkMeter::unlimited());
            let every =
                EveryStatement::a_member_is_judged_by(&record, &archive, Some(&[listing])).unwrap();
            assert_eq!(borne_out_by_the_content(&every), is_borne_out);
        }
    }

    #[test]
    fn contents_bear_out_a_statement_only_with_its_check_and_its_length() {
        let archive = Object::held(Vec::new(), WorkMeter::unlimited());
        for (check, length, is_borne_out) in [
            (CONTENT.check, 9, true),
            (CONTENT.check, 8, false),
            (CONTENT.check ^ 1, 9, false),
        ] {
            let header = header_telling(check, length);
            let mut every = EveryStatement::in_its_header_and_behind_its_data(
                &Fields::of(&header),
                DATA,
                &archive,
            )
            .unwrap();
            assert_eq!(borne_out_by_the_content(&every), is_borne_out);

            every.each.insert(
                0,
                ToldOfItsContent {
                    check: Some(CONTENT.check),
                    real_size: CONTENT.length,
                    modified_at: [0; 2],
                    is_understood: true,
                },
            );
            assert_eq!(borne_out_by_the_content(&every), is_borne_out);
        }
    }
}
