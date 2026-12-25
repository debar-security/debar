mod entries;
mod header;
mod name;
mod numbers;

use debar_image::ObjectKind;

use crate::accounts::AccountsForItself;
use crate::context::ModuleContext;
use crate::cpio::entries::Entries;
use crate::cpio::header::Layout;
use crate::formats::Format;
use crate::module::{FormatModule, ModuleError, ModuleOutput, PartSource, Stage};
use crate::object::Object;

pub struct CpioArchives;

pub static CPIO_ARCHIVES: CpioArchives = CpioArchives;

pub const FORMAT: Format = Format {
    name: "cpio",
    kinds: &CLAIMED_KINDS,
    found_inside: &[],
    opened_by: &[&CPIO_ARCHIVES],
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
        AccountsForItself::NotYet { listed_as: "cpio" }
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
