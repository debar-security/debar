use std::collections::BTreeSet;

use debar_platform::input::{InputError, ObjectBytes as _};

use crate::little_endian::Fields;
use crate::zip::directories::{
    CENTRAL_RECORD_MAGIC, LOCAL_HEADER_MAGIC, central_record_length, charge_a_structure,
};
use crate::zip::every_reading::{
    EndOfADirectory, EveryReading, Followed, LastEndRecord, MOST_HELD_TO_TELL_REPEATS, RecordRead,
    Way, Ways,
};
use crate::zip::headers::{
    DeclaredSizes, ENCRYPTED, ENCRYPTION_HEADER_LENGTH, LocalParse, SIZES_IN_A_DATA_DESCRIPTOR,
    SizesTold, local_record_at,
};
use crate::zip::marks::MarksOf;
use crate::zip::settlement::headers_agree;

const POSITION_OF_A_HEADER_FOUND: u64 = 0;

#[derive(Default)]
pub struct RecordsLedTo(BTreeSet<u64>);

impl RecordsLedTo {
    pub fn note(&mut self, record_at: u64) {
        if self.0.len() < MOST_HELD_TO_TELL_REPEATS {
            self.0.insert(record_at);
        }
    }

    fn hold(&self, record_at: u64) -> bool {
        self.0.contains(&record_at)
    }
}

struct WherePlacesMayCountFrom {
    wherever_the_record_is: Vec<u64>,
    up_to_the_next_end: Vec<u64>,
    next_end_at: Option<u64>,
}

#[derive(Default)]
struct WhatItTellsOf {
    an_encrypted_member: Option<HowTold>,
    another_member_alike: bool,
}

enum HowTold {
    Alike,
    Otherwise,
}

impl EveryReading<'_, '_, '_> {
    pub(super) fn each_record_no_end_record_leads_to(
        &mut self,
        led_to: &RecordsLedTo,
    ) -> Result<(), InputError> {
        let last = LastEndRecord::of(self.archive)?;
        let mut places = self.where_any_places_may_count_from(&last)?;
        let mut central_records = MarksOf::of(self.archive, CENTRAL_RECORD_MAGIC);
        let mut from = 0;
        while let Some(at) = central_records.next_from(from)? {
            from = at.saturating_add(1);
            if led_to.hold(at) {
                continue;
            }
            if places.next_end_at.is_some_and(|end_at| end_at < at) {
                self.go_on_to_the_end_behind(at, &last, &mut places)?;
            }
            self.read_by_its_mark(at, &places)?;
            if self.left_for_records == 0 {
                break;
            }
        }
        if let Some(at) = self.leads_to_no_member_at
            && self.an_encrypted_member_stands_here()?
        {
            self.left_out(at);
        }
        Ok(())
    }

    fn read_by_its_mark(
        &mut self,
        at: u64,
        places: &WherePlacesMayCountFrom,
    ) -> Result<(), InputError> {
        charge_a_structure(self.archive)?;
        let Some(fixed) = self.records.read::<46>(at)? else {
            return self.leads_to_no_member(at);
        };
        let length = central_record_length(&Fields::of(&fixed));
        let in_the_file = length.min(self.archive.length().saturating_sub(at));
        self.left_for_records = self.left_for_records.saturating_sub(in_the_file);
        if self.left_for_records == 0 {
            self.left_out(at);
            return Ok(());
        }
        let record = RecordRead { at, fixed };
        let mut found = WhatItTellsOf::default();
        let mut tried = Vec::new();
        for base in places
            .wherever_the_record_is
            .iter()
            .chain(&places.up_to_the_next_end)
        {
            if !tried.contains(base) {
                tried.push(*base);
                self.read_where_places_count_from(*base, &record, &mut found)?;
            }
        }
        match found {
            WhatItTellsOf {
                an_encrypted_member: Some(HowTold::Otherwise),
                ..
            } => {
                self.left_out(at);
                Ok(())
            }
            WhatItTellsOf {
                an_encrypted_member: Some(HowTold::Alike),
                ..
            }
            | WhatItTellsOf {
                another_member_alike: true,
                ..
            } => Ok(()),
            WhatItTellsOf { .. } => self.leads_to_no_member(at),
        }
    }

    fn read_where_places_count_from(
        &mut self,
        base: u64,
        record: &RecordRead,
        found: &mut WhatItTellsOf,
    ) -> Result<(), InputError> {
        let central = Fields::of(&record.fixed);
        let way = Followed {
            starts_at: record.at,
            base,
            ways: Ways::of(&[Way::ByItsMarkAlone]),
        };
        for told in self.each_way_told_at(record.at, &central, base)?.ways {
            charge_a_structure(self.archive)?;
            let Some(place) = self.place_in_the_file(told.local_header_at) else {
                continue;
            };
            let Some(header) = self
                .headers
                .read::<30>(place)?
                .filter(|header| header.starts_with(LOCAL_HEADER_MAGIC))
            else {
                continue;
            };
            let local = Fields::of(&header);
            let sizes = DeclaredSizes {
                compressed: told.compressed,
                real: told.real,
            };
            let are_alike = headers_agree(&local, &central, sizes);
            if local.u16_at(6) & ENCRYPTED == 0 {
                found.another_member_alike |= are_alike && checks_agree(&local, &central);
                continue;
            }
            let has_data =
                local.u16_at(6) & SIZES_IN_A_DATA_DESCRIPTOR != 0 || local.u32_at(18) != 0;
            let leaves_its_data_out = has_data && sizes.compressed < ENCRYPTION_HEADER_LENGTH;
            if are_alike && !leaves_its_data_out {
                found.an_encrypted_member = Some(HowTold::Alike);
            } else {
                found.an_encrypted_member.get_or_insert(HowTold::Otherwise);
            }
            self.member_read_at(place, &central, told, &way, None)?;
        }
        Ok(())
    }

    fn where_any_places_may_count_from(
        &mut self,
        last: &LastEndRecord,
    ) -> Result<WherePlacesMayCountFrom, InputError> {
        let archive = self.archive;
        let mut from = vec![0];
        from.extend(self.marked.first_header_at);
        let ends = [last.at]
            .into_iter()
            .flatten()
            .map(|at| EndOfADirectory::told_by_an_end_record(archive, at, last))
            .chain(
                last.zip64_records_at
                    .into_iter()
                    .flatten()
                    .map(|at| EndOfADirectory::told_by_a_zip64_record(archive, at, last)),
            );
        for end in ends {
            from.extend(end?.and_then(|end| end.places_count_from()));
        }
        Ok(WherePlacesMayCountFrom {
            wherever_the_record_is: from,
            up_to_the_next_end: Vec::new(),
            next_end_at: Some(0),
        })
    }

    fn go_on_to_the_end_behind(
        &mut self,
        record_at: u64,
        last: &LastEndRecord,
        places: &mut WherePlacesMayCountFrom,
    ) -> Result<(), InputError> {
        let archive = self.archive;
        let end_record_at = self.marked.end_records.next_from(record_at)?;
        let zip64_record_at = self.marked.zip64_records.next_from(record_at)?;
        places.next_end_at = end_record_at.into_iter().chain(zip64_record_at).min();
        places.up_to_the_next_end.clear();
        let told = [
            match end_record_at {
                Some(at) => EndOfADirectory::told_by_an_end_record(archive, at, last)?,
                None => None,
            },
            match zip64_record_at {
                Some(at) => EndOfADirectory::told_by_a_zip64_record(archive, at, last)?,
                None => None,
            },
        ];
        places.up_to_the_next_end.extend(
            told.iter()
                .flatten()
                .filter_map(EndOfADirectory::places_count_from),
        );
        Ok(())
    }

    fn leads_to_no_member(&mut self, at: u64) -> Result<(), InputError> {
        if self.leads_to_no_member_at.is_none() && self.carried.member_holding(at)?.is_none() {
            self.leads_to_no_member_at = Some(at);
        }
        Ok(())
    }

    fn an_encrypted_member_stands_here(&mut self) -> Result<bool, InputError> {
        if self.led_to_an_encrypted_member {
            return Ok(true);
        }
        let mut headers = MarksOf::of(self.archive, LOCAL_HEADER_MAGIC);
        let mut from = 0;
        while let Some(at) = headers.next_from(from)? {
            charge_a_structure(self.archive)?;
            let is_encrypted = matches!(
                local_record_at(self.archive, at, SizesTold::Nowhere, POSITION_OF_A_HEADER_FOUND)?,
                LocalParse::Accepted { record, .. } if record.encrypted
            );
            if is_encrypted {
                return Ok(true);
            }
            from = at.saturating_add(1);
        }
        Ok(false)
    }
}

impl EndOfADirectory {
    fn places_count_from(&self) -> Option<u64> {
        self.directory_by_its_length()
            .map(|starts_at| starts_at.wrapping_sub(self.said_to_start_at))
    }
}

fn checks_agree(local: &Fields<'_>, central: &Fields<'_>) -> bool {
    local.u16_at(6) & SIZES_IN_A_DATA_DESCRIPTOR != 0 || local.u32_at(14) == central.u32_at(16)
}
