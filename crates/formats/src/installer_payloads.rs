use debar_image::ObjectKind;

use crate::accounts::{AccountsForItself, ContentOwed};
use crate::context::ModuleContext;
use crate::executable_layout::installer_carrying_its_files;
use crate::facts::{Fact, Unsupported};
use crate::limits::Limit;
use crate::module::{FormatModule, ModuleError, ModuleOutput, PartSource, Stage};
use crate::object::Object;

pub struct InstallerPayloads;

pub static INSTALLER_PAYLOADS: InstallerPayloads = InstallerPayloads;

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::WindowsExecutable];

impl FormatModule for InstallerPayloads {
    fn kinds(&self) -> &[ObjectKind] {
        &CLAIMED_KINDS
    }

    fn stage(&self) -> Stage {
        Stage::AfterOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::ByItsParts
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        let left_unopened = if context.records_wanted() || context.facts_wanted() {
            let looked_for = installer_carrying_its_files(
                &object,
                &context.work(),
                context.regenerated_reading(),
            )?;
            if looked_for.some_resources_left_out {
                context.reached_silently(Limit::RegeneratedReadingMemory);
            }
            looked_for.found
        } else {
            None
        };
        Ok(Box::new(PayloadLeftUnopened(
            left_unopened.map(|installer| (context.content_owed(), installer)),
        )))
    }
}

struct PayloadLeftUnopened(Option<(ContentOwed, Unsupported)>);

impl<'o> PartSource<'o> for PayloadLeftUnopened {
    fn next(
        &mut self,
        _context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        Ok(self
            .0
            .take()
            .map(|(owed, installer)| owed.named_by(Fact::Unsupported(installer))))
    }
}
