use debar_image::ObjectKind;
use debar_matching::ExecutableSection;

use crate::context::ModuleContext;
use crate::executable_layout::hashed_sections;
use crate::module::{FormatModule, ModuleError, ModuleOutput, PartSource, Stage};
use crate::object::Object;

pub struct WindowsExecutableSections;

pub static WINDOWS_EXECUTABLE_SECTIONS: WindowsExecutableSections = WindowsExecutableSections;

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::WindowsExecutable];

impl FormatModule for WindowsExecutableSections {
    fn kinds(&self) -> &[ObjectKind] {
        &CLAIMED_KINDS
    }

    fn stage(&self) -> Stage {
        Stage::AfterOwnBytes
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        _context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(Sections(Some(hashed_sections(&object)?))))
    }
}

struct Sections(Option<Vec<ExecutableSection>>);

impl<'o> PartSource<'o> for Sections {
    fn next(
        &mut self,
        _context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        Ok(self.0.take().map(ModuleOutput::ExecutableSections))
    }
}
