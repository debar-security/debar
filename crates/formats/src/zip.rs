mod bytes_in_use;
mod carried_data;
mod catalogue;
mod copied_out;
mod decoded;
mod decoded_before_the_damage;
mod deflate64;
mod directories;
mod every_reading;
mod headers;
mod imploded;
mod listed_sizes;
mod marks;
mod members;
mod members_left_out;
mod members_read_apart;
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
    MembersReadInside, ModuleError, ObjectWindow, PartSource, Settled, Stage,
};
use crate::object::Object;
use crate::where_it_ends::WhereItEnds;
use crate::zip::headers::{
    ItsStartHeld, LocalParse, Record, Rejection, SizesTold, holds_nothing, local_record_at,
    read_by_a_program_that_checks_few_fields, reads_as_a_local_header,
    record_told_by_its_zip64_field,
};
use crate::zip::members::Members;
use crate::zip::members_left_out::left_out_of_a_find;
use crate::zip::passed_over::may_be_passed_over;

const POSITION_OF_A_CHECKED_HEADER: u64 = 0;

pub struct ZipArchives;

pub static ZIP_ARCHIVES: ZipArchives = ZipArchives;

pub const FORMAT: Format = Format {
    name: "zip",
    kinds: &CLAIMED_KINDS,
    found_inside: &[ObjectKind::ZipSelfExtracting],
    opened_by: &[&ZIP_ARCHIVES],
    ends: WhereItEnds::WhereItsStructureEndsIfItStandsFirst(settlement::end_of_an_archive),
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
        let object = from;
        let from = &ItsStartHeld::read_from(object)?;
        let (entry, found) =
            match local_record_at(from, 0, SizesTold::Nowhere, POSITION_OF_A_CHECKED_HEADER)? {
                LocalParse::NoHeader | LocalParse::HeaderCutShort => {
                    return refused(object, from, LeftOutOfAFind::ForItsDamage);
                }
                LocalParse::Rejected { entry, because } => (entry, Err(because)),
                LocalParse::Accepted { entry, record } => (entry, Ok(record)),
            };
        let after_the_entry = entries(entry);
        match found {
            Err(because) => {
                if because == Rejection::SizesInZip64Fields
                    && let Some(record) = record_told_by_its_zip64_field(from, 0)?
                {
                    return Ok(told_by_its_zip64_field(
                        &record,
                        left_out_of_a_find(because),
                    ));
                }
                refused(object, from, left_out_of_a_find(because))
            }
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
            Ok(record) if record.compressed_size == 0 || record.real_size == 0 => {
                refused(object, from, LeftOutOfAFind::ForItsDamage)
            }
            Ok(record) if !reads_as_a_local_header(from) => {
                Ok(HeaderCheck::HoldsWhatAProgramMayPassOver {
                    length: record.end(),
                })
            }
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
        not_read: &mut dyn FnMut(ListedMember),
    ) -> Result<Settled, ModuleError> {
        Ok(settlement::settled(object, read, not_read)?)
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

fn refused(
    object: &Object<'_>,
    from: &ItsStartHeld<'_>,
    left_out: LeftOutOfAFind,
) -> Result<HeaderCheck, ModuleError> {
    if reads_as_a_local_header(from) {
        return Ok(HeaderCheck::LeavesOut(left_out));
    }
    Ok(match read_by_a_program_that_checks_few_fields(from) {
        Some(read_as) if !may_be_passed_over(object, 0)? => {
            HeaderCheck::LeavesOutWhatAProgramReads {
                read_as,
                else_left_out: None,
            }
        }
        Some(_) | None => HeaderCheck::HoldsNothingOfItsFormat {
            because: "a ZIP mark with no local header after it",
        },
    })
}

fn told_by_its_zip64_field(record: &Record, else_left_out: LeftOutOfAFind) -> HeaderCheck {
    match record.read_apart() {
        Some(read_as) => HeaderCheck::LeavesOutWhatAProgramReads {
            read_as,
            else_left_out: Some(else_left_out),
        },
        None => HeaderCheck::HoldsNothingOfItsFormat {
            because: "a ZIP entry whose ZIP64 field says that it holds nothing",
        },
    }
}
