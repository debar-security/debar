mod archive_walk;
mod entries;
mod keystream;
mod members;
mod onward;
mod script;
mod unpacking;
mod words;

use debar_image::ObjectKind;
use debar_matching::{INSTRUCTIONS_FOR_A_UNIT_ON_THE_CORPUS, WorkMeter};
use debar_platform::input::InputError;

use crate::accounts::{Accounts, AccountsForItself, AfterTheWindow, BytesInUse, StatesBytesInUse};
use crate::autoit::entries::Entries;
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
    ends: WhereItEnds::WhereItsStructureEnds(archive_walk::end_of_an_archive),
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

fn charge_instructions(work: &WorkMeter, instructions: u64) -> Result<(), InputError> {
    work.charge_within_the_budget(instructions.div_ceil(INSTRUCTIONS_FOR_A_UNIT_ON_THE_CORPUS))
}
