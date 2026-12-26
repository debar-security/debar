mod archive_walk;
mod entries;
mod keystream;
mod members;
mod onward;
mod script;
mod unpacking;
mod words;

use debar_image::ObjectKind;
use debar_platform::input::InputError;

use crate::accounts::{Accounts, AccountsForItself, AfterTheWindow, BytesInUse, StatesBytesInUse};
use crate::autoit::entries::Entries;
use crate::autoit::members::MARK;
use crate::context::ModuleContext;
use crate::formats::Format;
use crate::module::{FormatModule, ModuleError, ObjectWindow, PartSource, Stage};
use crate::object::Object;
use crate::where_it_ends::WhereItEnds;

pub struct AutoItScripts;

pub static AUTOIT_SCRIPTS: AutoItScripts = AutoItScripts;

pub const FORMAT: Format = Format {
    name: "autoit",
    kinds: &CLAIMED_KINDS,
    found_inside: &[],
    opened_by: &[&AUTOIT_SCRIPTS],
    ends: WhereItEnds::WhereItsStructureEnds(archive_walk::ends_no_further_archive_follows),
    marked_away_from_its_first_byte: None,
};

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::AutoIt];

impl FormatModule for AutoItScripts {
    fn kinds(&self) -> &[ObjectKind] {
        &CLAIMED_KINDS
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::ByItsPartsAndItsBytesInUse(self)
    }

    fn opens_an_object_again_at_each_mark(&self) -> bool {
        true
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(Entries::of(object)))
    }
}

impl StatesBytesInUse for AutoItScripts {
    fn bytes_in_use(
        &self,
        object: &Object<'_>,
        _accounts: &Accounts,
        each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
    ) -> Result<BytesInUse, InputError> {
        archive_walk::each_window_in_use(object, each)?;
        Ok(BytesInUse::Stated)
    }
}

#[must_use]
pub fn starts_a_compiled_autoit_script(first_bytes: &[u8]) -> bool {
    first_bytes.starts_with(MARK)
}
