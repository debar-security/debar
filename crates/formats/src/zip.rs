mod bytes_in_use;
mod catalogue;
mod copied_out;
mod decoded;
mod decoded_before_the_damage;
mod deflate64;
mod directories;
mod ends_in_a_row;
mod headers;
mod imploded;
mod listed_sizes;
mod marks;
mod members;
mod members_left_out;
mod office_open;
mod passed_over;
mod read_in_pieces;
mod settlement;
mod shannon_fano;
mod zip64_records;

use debar_image::ObjectKind;

use debar_platform::input::InputError;

use crate::accounts::{Accounts, AccountsForItself, AfterTheWindow, BytesInUse, StatesBytesInUse};
use crate::context::ModuleContext;
use crate::formats::Format;
use crate::module::{
    AfterTheEntry, ContainerEntry, FormatModule, HeaderCheck, LeftOutOfAFind, ListedMember,
    MembersReadInside, ModuleError, ObjectWindow, PartSource, Settled, Stage, ToldInSeveralWays,
};
use crate::object::Object;
use crate::where_it_ends::WhereItEnds;
use crate::zip::headers::{
    ItsStartHeld, LocalParse, SizesTold, holds_nothing, local_record_at, reads_as_a_local_header,
};
use crate::zip::members::Members;
use crate::zip::members_left_out::left_out_of_a_find;

const POSITION_OF_A_CHECKED_HEADER: u64 = 0;

pub struct ZipArchives;

pub static ZIP_ARCHIVES: ZipArchives = ZipArchives;

pub const FORMAT: Format = Format {
    name: "zip",
    kinds: &CLAIMED_KINDS,
    found_inside: &[ObjectKind::ZipSelfExtracting],
    opened_by: &[&ZIP_ARCHIVES],
    ends: WhereItEnds::WhereItsStructureEndsAndTellsItsStart {
        of_a_whole_object: settlement::end_of_an_archive,
        of_a_row: ends_in_a_row::ends_of_archives_in_a_row,
    },
    marked_away_from_its_first_byte: None,
};

const CLAIMED_KINDS: [ObjectKind; 5] = [
    ObjectKind::Zip,
    ObjectKind::OfficeOpenWord,
    ObjectKind::OfficeOpenPresentation,
    ObjectKind::OfficeOpenSpreadsheet,
    ObjectKind::HangulOpen,
];

impl StatesBytesInUse for ZipArchives {
    fn bytes_in_use(
        &self,
        object: &Object<'_>,
        accounts: &Accounts,
        each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
    ) -> Result<BytesInUse, InputError> {
        bytes_in_use::bytes_in_use(object, accounts, each)
    }
}

impl FormatModule for ZipArchives {
    fn kinds(&self) -> &[ObjectKind] {
        &CLAIMED_KINDS
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::ByItsPartsAndItsBytesInUse(self)
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(Members::new(object, context)))
    }

    fn header_check(
        &self,
        from: &Object<'_>,
        entries: &mut dyn FnMut(ContainerEntry) -> AfterTheEntry,
    ) -> Result<HeaderCheck, ModuleError> {
        let from = &ItsStartHeld::read_from(from)?;
        let (entry, found) =
            match local_record_at(from, 0, SizesTold::Nowhere, POSITION_OF_A_CHECKED_HEADER)? {
                LocalParse::NoHeader | LocalParse::HeaderCutShort => {
                    return Ok(left_out_if_it_is_a_header(
                        from,
                        LeftOutOfAFind::ForItsDamage,
                    ));
                }
                LocalParse::Rejected { entry, because } => (entry, Err(because)),
                LocalParse::Accepted { entry, record } => (entry, Ok(record)),
            };
        let after_the_entry = entries(entry);
        match found {
            Err(because) => Ok(left_out_if_it_is_a_header(
                from,
                left_out_of_a_find(because),
            )),
            Ok(_) if after_the_entry == AfterTheEntry::Stop => {
                Ok(HeaderCheck::HoldsNothingOfItsFormat {
                    because: "a header whose entry ended the scan",
                })
            }
            Ok(record) if holds_nothing(&record, from)? => {
                Ok(HeaderCheck::HoldsNothingOfItsFormat {
                    because: "a ZIP entry that holds nothing",
                })
            }
            Ok(record) if record.compressed_size == 0 || record.real_size == 0 => Ok(
                left_out_if_it_is_a_header(from, LeftOutOfAFind::ForItsDamage),
            ),
            Ok(record) => Ok(HeaderCheck::Holds {
                length: record.end(),
            }),
        }
    }

    fn mark_ending_its_archives(&self) -> Option<[u8; 4]> {
        directories::END_RECORD_MAGIC.first_chunk().copied()
    }

    fn archives_inside_settled(
        &self,
        object: &Object<'_>,
        read: &MembersReadInside<'_>,
        told_in_several_ways: ToldInSeveralWays,
        not_read: &mut dyn FnMut(ListedMember),
    ) -> Result<Settled, ModuleError> {
        Ok(settlement::settled(
            object,
            read,
            told_in_several_ways,
            not_read,
        )?)
    }

    fn refined_kind(
        &self,
        object: &Object<'_>,
        typed_as: ObjectKind,
        entries: &mut dyn FnMut(ContainerEntry) -> AfterTheEntry,
    ) -> Result<Option<ObjectKind>, ModuleError> {
        if typed_as != ObjectKind::Zip {
            return Ok(None);
        }
        Ok(office_open::office_kind(object, entries)?)
    }
}

fn left_out_if_it_is_a_header(from: &ItsStartHeld<'_>, left_out: LeftOutOfAFind) -> HeaderCheck {
    if reads_as_a_local_header(from) {
        HeaderCheck::LeavesOut(left_out)
    } else {
        HeaderCheck::HoldsNothingOfItsFormat {
            because: "a ZIP mark with no local header after it",
        }
    }
}
