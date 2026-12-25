mod as_the_format_states_it;
mod bit_window;
mod bytes_in_use;
mod code_tables;
mod decoding;
mod digest;
mod extraction;
mod fastest_decoder;
mod header_search;
mod headers;
mod huffman_decoder;
mod members;
mod sliding_output;

use debar_image::ObjectKind;
use debar_platform::input::InputError;

use crate::accounts::{Accounts, AccountsForItself, AfterTheWindow, BytesInUse, StatesBytesInUse};
use crate::arj::header_search::a_header_that_holds_is;
use crate::arj::headers::{
    a_header_without_its_size_stands_at, an_end_mark_ends_at,
    archive_length_the_reference_measures, end_of_an_archive_of_no_files,
};
use crate::arj::members::Members;
use crate::context::ModuleContext;
use crate::formats::Format;
use crate::module::{
    AfterTheEntry, ContainerEntry, FormatModule, HeaderCheck, ModuleError, ObjectWindow,
    PartSource, Stage,
};
use crate::object::Object;
use crate::where_it_ends::WhereItEnds;

pub struct ArjArchives;

pub static ARJ_ARCHIVES: ArjArchives = ArjArchives;

pub const FORMAT: Format = Format {
    name: "arj",
    kinds: &CLAIMED_KINDS,
    found_inside: &[ObjectKind::ArjSelfExtracting],
    opened_by: &[&ARJ_ARCHIVES],
    ends: WhereItEnds::WhereItsStructureEnds(as_the_format_states_it::end_of_an_archive),
    marked_away_from_its_first_byte: None,
};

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
            None => HeaderCheck::HoldsNothingOfItsFormat {
                because: "an ARJ mark with no main header after it that holds",
            },
        })
    }
}

pub fn an_arj_stands_unopened_in(
    object: &Object<'_>,
    stretch: ObjectWindow,
) -> Result<bool, InputError> {
    if an_end_mark_ends_at(object, stretch.offset)?
        && a_header_without_its_size_stands_at(object, stretch.offset)?
    {
        return Ok(true);
    }
    let up_to_the_stretch_s_end = object
        .window(0, stretch.end())
        .unwrap_or_else(|| object.clone());
    let mut archive_of_no_files_ends_at = stretch.offset;
    a_header_that_holds_is(object, stretch, |header| {
        if !header.describes_an_archive || header.starts_at < archive_of_no_files_ends_at {
            return Ok(true);
        }
        let Some(end) = end_of_an_archive_of_no_files(&up_to_the_stretch_s_end, header.ends_at)?
        else {
            return Ok(true);
        };
        archive_of_no_files_ends_at = end;
        a_header_without_its_size_stands_at(object, end)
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
