mod as_the_format_states_it;
mod bit_window;
mod bytes_in_use;
mod code_tables;
mod decoding;
mod digest;
mod extraction;
mod fastest_decoder;
mod headers;
mod huffman_decoder;
mod members;
mod sliding_output;

use debar_image::ObjectKind;
use debar_platform::input::InputError;

use crate::accounts::{Accounts, AccountsForItself, AfterTheWindow, BytesInUse, StatesBytesInUse};
use crate::arj::as_the_format_states_it::{Place, Stands, step_at};
use crate::arj::headers::{an_archive_s_own_header_holds, archive_length_the_reference_measures};
use crate::arj::members::Members;
use crate::context::ModuleContext;
use crate::module::{
    AfterTheEntry, ContainerEntry, FormatModule, HeaderCheck, ModuleError, ObjectWindow,
    PartSource, Stage,
};
use crate::object::Object;

pub struct ArjArchives;

pub static ARJ_ARCHIVES: ArjArchives = ArjArchives;

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::Arj];

impl FormatModule for ArjArchives {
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

    fn header_check(
        &self,
        from: &Object<'_>,
        _entries: &mut dyn FnMut(ContainerEntry) -> AfterTheEntry,
    ) -> Result<HeaderCheck, ModuleError> {
        Ok(match archive_length_the_reference_measures(from)? {
            Some(length) => HeaderCheck::Holds { length },
            None => HeaderCheck::Fails,
        })
    }
}

pub fn starts_an_arj_archive_of_unread_members(from: &Object<'_>) -> Result<bool, InputError> {
    if !an_archive_s_own_header_holds(from, Place::THE_START.at)? {
        return Ok(false);
    }
    let Some(behind) = step_at(from, Place::THE_START)?.next else {
        return Ok(true);
    };
    Ok(!matches!(step_at(from, behind)?.stands, Stands::TheEnd))
}

impl StatesBytesInUse for ArjArchives {
    fn bytes_in_use(
        &self,
        archive: &Object<'_>,
        _accounts: &Accounts,
        each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
    ) -> Result<BytesInUse, InputError> {
        bytes_in_use::bytes_in_use(archive, each)
    }
}
