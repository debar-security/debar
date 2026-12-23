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
use crate::arj::as_the_format_states_it::{Expected, Place, Stands, step_at};
use crate::arj::headers::{
    HeaderFound, an_archive_s_own_header_holds, archive_length_the_reference_measures,
    end_mark_ending_at, first_header_that_holds_near,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeftOfAnArj {
    Nothing,
    AnArchiveAt(u64),
    PartsOfIt,
}

pub fn left_of_an_arj_the_reference_does_not_open(
    from: &Object<'_>,
) -> Result<LeftOfAnArj, InputError> {
    if !an_archive_s_own_header_holds(from, Place::THE_START.at)? {
        return Ok(first_header_that_holds_near(from, Place::THE_START.at)?
            .map_or(LeftOfAnArj::Nothing, |found| left_where(&found)));
    }
    match step_at(from, Place::THE_START)?.next {
        Some(first) => left_from(from, first),
        None => Ok(LeftOfAnArj::PartsOfIt),
    }
}

pub fn left_of_an_arj_the_reference_ends_at(
    from: &Object<'_>,
    end: u64,
) -> Result<LeftOfAnArj, InputError> {
    match end_mark_ending_at(from, end)? {
        Some(at) => left_from(
            from,
            Place {
                at,
                expected: Expected::AMember,
            },
        ),
        None => Ok(LeftOfAnArj::Nothing),
    }
}

fn left_from(from: &Object<'_>, place: Place) -> Result<LeftOfAnArj, InputError> {
    let step = step_at(from, place)?;
    Ok(match (step.stands, step.next) {
        (Stands::TheEnd, None) => LeftOfAnArj::Nothing,
        (
            Stands::TheEnd,
            Some(Place {
                at,
                expected: Expected::AnArchive,
            }),
        ) => LeftOfAnArj::AnArchiveAt(at),
        (Stands::DamageBefore(found), _) => left_where(&found),
        _ => LeftOfAnArj::PartsOfIt,
    })
}

const fn left_where(found: &HeaderFound) -> LeftOfAnArj {
    if found.describes_an_archive {
        LeftOfAnArj::AnArchiveAt(found.at)
    } else {
        LeftOfAnArj::PartsOfIt
    }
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
