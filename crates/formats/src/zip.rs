mod bytes_in_use;
mod catalogue;
mod decoded;
mod decoded_before_the_damage;
mod deflate64;
mod directories;
mod headers;
mod imploded;
mod listed_sizes;
mod members;
mod members_left_out;
mod office_open;
mod read_in_pieces;
mod shannon_fano;

use debar_image::ObjectKind;

use debar_platform::input::InputError;

use crate::accounts::{Accounts, AccountsForItself, AfterTheWindow, BytesInUse, StatesBytesInUse};
use crate::context::ModuleContext;
use crate::module::{
    AfterTheEntry, ContainerEntry, FormatModule, HeaderCheck, LeftOutOfAFind, MarksOfMembers,
    ModuleError, ObjectWindow, PartSource, Stage,
};
use crate::object::Object;
use crate::zip::headers::{
    ItsStartHeld, LocalParse, holds_nothing, local_record_at, reads_as_a_local_header,
};
use crate::zip::members::Members;
use crate::zip::members_left_out::left_out_of_a_find;

const POSITION_OF_A_CHECKED_HEADER: u64 = 0;

pub struct ZipArchives;

pub static ZIP_ARCHIVES: ZipArchives = ZipArchives;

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
        let (entry, found) = match local_record_at(from, 0, None, POSITION_OF_A_CHECKED_HEADER)? {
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

    fn may_end_in_its_directory(&self, last_bytes: &[u8]) -> bool {
        directories::may_hold_an_end_record(last_bytes)
    }

    fn lists_what_is_not_there(
        &self,
        object: &Object<'_>,
        marks: MarksOfMembers,
        members_accounted_for_at: &[u64],
    ) -> Result<Option<u64>, ModuleError> {
        Ok(directories::lists_what_is_not_there(
            object,
            marks,
            members_accounted_for_at,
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
