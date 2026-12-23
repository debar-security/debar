mod as_the_format_states_it;
mod bit_window;
mod bytes_in_use;
mod code_tables;
mod decoding;
mod digest;
mod extraction;
mod fastest_decoder;
mod header_searches;
mod headers;
mod huffman_decoder;
mod members;
mod sliding_output;

use debar_image::ObjectKind;
use debar_platform::input::InputError;

use crate::accounts::{Accounts, AccountsForItself, AfterTheWindow, BytesInUse, StatesBytesInUse};
use crate::arj::as_the_format_states_it::{Expected, Place, Stands, step_at};
pub use crate::arj::header_searches::ArjHeaderSearches;
use crate::arj::headers::{
    MARK_BYTES, an_archive_s_own_header_holds, archive_length_the_reference_measures,
    end_mark_ending_at,
};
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

pub fn an_arj_the_reference_does_not_open_holds_more(
    object: &Object<'_>,
    archive_at: u64,
    searches: &mut ArjHeaderSearches,
) -> Result<bool, InputError> {
    if !an_archive_s_own_header_holds(object, archive_at)? {
        return searches.a_header_holds_from(object, archive_at.saturating_add(MARK_BYTES));
    }
    let start = Place {
        at: archive_at,
        expected: Expected::AnArchive,
    };
    match step_at(object, start, searches)?.next {
        Some(first) => more_is_held_from(object, first, searches),
        None => Ok(true),
    }
}

pub fn an_arj_holds_more_behind_the_reference_s_end(
    object: &Object<'_>,
    ends_at: u64,
    searches: &mut ArjHeaderSearches,
) -> Result<bool, InputError> {
    match end_mark_ending_at(object, ends_at)? {
        Some(at) => more_is_held_from(
            object,
            Place {
                at,
                expected: Expected::AMember,
            },
            searches,
        ),
        None => Ok(false),
    }
}

fn more_is_held_from(
    object: &Object<'_>,
    place: Place,
    searches: &mut ArjHeaderSearches,
) -> Result<bool, InputError> {
    let step = step_at(object, place, searches)?;
    Ok(match (step.stands, step.next) {
        (Stands::TheEnd, None) => false,
        (
            Stands::TheEnd,
            Some(Place {
                at,
                expected: Expected::AnArchive,
            }),
        ) => !searches.judged_by_itself(at),
        _ => true,
    })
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
