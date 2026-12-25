mod after_the_end;
mod bytes_in_use;
mod entries;
mod header;
mod name;
mod numbers;

use debar_image::ObjectKind;
use debar_platform::input::InputError;

use crate::accounts::{
    Accounts, AccountsForItself, AfterTheWindow, BytesInUse, StatesBytesInUse, everything_in,
};
use crate::context::ModuleContext;
use crate::cpio::entries::Entries;
use crate::cpio::header::Layout;
use crate::formats::Format;
use crate::module::{FormatModule, ModuleError, ModuleOutput, ObjectWindow, PartSource, Stage};
use crate::object::Object;
use crate::where_it_ends::WhereItEnds;

pub struct CpioArchives;

pub static CPIO_ARCHIVES: CpioArchives = CpioArchives;

pub const FORMAT: Format = Format {
    name: "cpio",
    kinds: &CLAIMED_KINDS,
    found_inside: &[],
    opened_by: &[&CPIO_ARCHIVES],
    ends: WhereItEnds::ItsModuleReadsOrNamesWhatFollows,
    marked_away_from_its_first_byte: None,
};

const CLAIMED_KINDS: [ObjectKind; 4] = [
    ObjectKind::CpioOld,
    ObjectKind::CpioOdc,
    ObjectKind::CpioNewc,
    ObjectKind::CpioCrc,
];

struct NoEntries;

impl<'o> PartSource<'o> for NoEntries {
    fn next(
        &mut self,
        _context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        Ok(None)
    }
}

impl FormatModule for CpioArchives {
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
        Ok(match Layout::of(context.current_kind()) {
            Some(layout) => Box::new(Entries::new(object, layout)),
            None => Box::new(NoEntries),
        })
    }
}

impl StatesBytesInUse for CpioArchives {
    fn bytes_in_use(
        &self,
        object: &Object<'_>,
        _accounts: &Accounts,
        each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
    ) -> Result<BytesInUse, InputError> {
        if let Some(layout) = Layout::of_an_archive_that_starts(object)? {
            return bytes_in_use::bytes_in_use(object, layout, each);
        }
        each(everything_in(object));
        Ok(BytesInUse::Stated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_kind_the_module_claims_has_a_layout() {
        for kind in CLAIMED_KINDS {
            assert!(Layout::of(kind).is_some(), "{kind:?}");
        }
        assert_eq!(Layout::of(ObjectKind::PosixTar), None);
    }
}
