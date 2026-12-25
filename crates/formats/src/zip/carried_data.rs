use std::ops::Range;

use debar_platform::input::InputError;

use crate::little_endian::Fields;
use crate::object::Object;
use crate::zip::copied_out::{CopiedOut, DataOfAMember};
use crate::zip::directories::{END_RECORD_LENGTH, LOCAL_HEADER_LENGTH};
use crate::zip::headers::LOCAL_HEADER_MAGIC;
use crate::zip::read_in_pieces::ReadInPieces;
use crate::zip::settlement::{HowRead, MembersRead};

const STORED: u16 = 0;

pub struct CarriedData<'a, 'o> {
    read: &'a dyn MembersRead,
    headers: ReadInPieces<'a, 'o>,
    end_records_copied: CopiedOut<'a, 'o>,
}

impl<'a, 'o> CarriedData<'a, 'o> {
    pub const fn of(archive: &'a Object<'o>, read: &'a dyn MembersRead) -> Self {
        Self {
            read,
            headers: ReadInPieces::of(archive),
            end_records_copied: CopiedOut::of(archive),
        }
    }

    pub fn holds_an_end_record(&mut self, at: u64) -> Result<bool, InputError> {
        let record = at..at.saturating_add(END_RECORD_LENGTH);
        Ok(self.read.scanned_apart_around(&record).is_some() || self.member_holding(at)?.is_some())
    }

    pub fn member_holding(&mut self, at: u64) -> Result<Option<DataOfAMember>, InputError> {
        let Some((starts_at, read)) = self.read.last_up_to(at) else {
            return Ok(None);
        };
        let Some(header) = self
            .headers
            .read::<30>(starts_at)?
            .filter(|header| header.starts_with(&LOCAL_HEADER_MAGIC))
        else {
            return Ok(None);
        };
        let local = Fields::of(&header);
        let (packed, method) = match read {
            HowRead::NamedAsLeftOut => return Ok(None),
            HowRead::As { sizes, method, .. } => (sizes.compressed, method),
            HowRead::AsItsLocalHeaderTells => (u64::from(local.u32_at(18)), local.u16_at(8)),
        };
        let data_at = data_of_a_header_at(starts_at, &local);
        let data = DataOfAMember {
            starts_at: data_at,
            ends_at: data_at.saturating_add(packed),
            method,
        };
        Ok(data.holds(at).then_some(data))
    }

    pub fn as_it_stands_around(
        &mut self,
        record: &Range<u64>,
    ) -> Result<Option<Range<u64>>, InputError> {
        if let Some(part) = self.read.scanned_apart_around(record) {
            return Ok(Some(part));
        }
        Ok(self
            .member_holding(record.start)?
            .filter(|data| data.method == STORED)
            .map(|data| data.starts_at..data.ends_at))
    }

    pub fn copy_around_an_end_record(
        &mut self,
        at: u64,
        holding: u64,
    ) -> Result<Option<Range<u64>>, InputError> {
        if let Some(copy) = self.as_it_stands_around(&(at..at.saturating_add(END_RECORD_LENGTH)))? {
            return Ok(Some(copy));
        }
        let Some(data) = self.member_holding(at)? else {
            return Ok(None);
        };
        while let Some(copy) = self
            .end_records_copied
            .next_copy_around_an_end_record(data, at)?
        {
            if copy.contains(&holding) {
                return Ok(Some(copy));
            }
        }
        Ok(None)
    }
}

pub fn data_of_a_header_at(at: u64, header: &Fields<'_>) -> u64 {
    [26, 28]
        .iter()
        .fold(at.saturating_add(LOCAL_HEADER_LENGTH), |end, length| {
            end.saturating_add(u64::from(header.u16_at(*length)))
        })
}
