use debar_image::ObjectKind;

use crate::context::ModuleContext;
use crate::executable_layout::installer_carrying_its_files;
use crate::facts::{Fact, Unsupported};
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

    fn open<'o>(
        &self,
        object: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        let left_unopened = if context.records_wanted() || context.facts_wanted() {
            installer_carrying_its_files(&object, &context.work())?
        } else {
            None
        };
        Ok(Box::new(PayloadLeftUnopened(left_unopened)))
    }
}

struct PayloadLeftUnopened(Option<Unsupported>);

impl<'o> PartSource<'o> for PayloadLeftUnopened {
    fn next(
        &mut self,
        _context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        Ok(self
            .0
            .take()
            .map(|installer| ModuleOutput::Fact(Fact::Unsupported(installer))))
    }
}
