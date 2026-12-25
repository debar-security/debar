mod bzip2_member;
mod decoded_output;
mod deflate_member;
mod member_decoding;
mod members;
pub(crate) mod records;
mod walk;

use debar_image::ObjectKind;
use debar_platform::input::InputError;

use crate::accounts::{Accounts, AccountsForItself, AfterTheWindow, BytesInUse, StatesBytesInUse};
use crate::alz::members::Members;
use crate::alz::walk::{Bytes, Place, Stated, step_at};
use crate::context::ModuleContext;
use crate::formats::Format;
use crate::module::{FormatModule, ModuleError, ObjectWindow, PartSource, Stage};
use crate::object::Object;
use crate::where_it_ends::WhereItEnds;

pub struct AlzArchives;

pub static ALZ_ARCHIVES: AlzArchives = AlzArchives;

pub const FORMAT: Format = Format {
    name: "alz",
    kinds: &CLAIMED_KINDS,
    found_inside: &[],
    opened_by: &[&ALZ_ARCHIVES],
    ends: WhereItEnds::WhereItsStructureEnds(walk::end_of_an_archive),
    marked_away_from_its_first_byte: None,
};

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::Alz];

impl FormatModule for AlzArchives {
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
        archive: Object<'o>,
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(Members::of(archive)))
    }
}

impl StatesBytesInUse for AlzArchives {
    fn bytes_in_use(
        &self,
        archive: &Object<'_>,
        _accounts: &Accounts,
        each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
    ) -> Result<BytesInUse, InputError> {
        let mut place = Place::THE_START;
        while let Some(step) = step_at(archive, place)? {
            place = step.next;
            let in_use = match step.stated {
                Stated::Member {
                    member,
                    bytes: Bytes::ReadHere,
                    ..
                } => member.data_in(archive),
                Stated::Unreadable(window) => window,
                Stated::Member { .. } => continue,
            };
            if in_use.length > 0 && each(in_use) == AfterTheWindow::Stop {
                break;
            }
        }
        Ok(BytesInUse::Stated)
    }
}
