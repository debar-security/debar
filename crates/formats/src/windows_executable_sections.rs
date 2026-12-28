use debar_image::{EngineFeature, ObjectKind};
use debar_matching::ExecutableSection;
use debar_platform::input::InputError;

use crate::accounts::AccountsForItself;
use crate::context::ModuleContext;
use crate::executable_layout::{
    HeadersHeld, hashed_sections, headers_held, where_its_sections_and_certificates_end,
};
use crate::limits::Limit;
use crate::module::{
    AfterTheEntry, ContainerEntry, FeatureSwitch, FormatModule, HeaderCheck, LeftOutOfAFind,
    ModuleError, ModuleOutput, PartSource, Stage, nothing_left_unopened,
};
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

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::NotYet {
            listed_as: "Windows executable sections",
        }
    }

    fn feature_switch(&self) -> Option<FeatureSwitch> {
        Some(FeatureSwitch {
            feature: EngineFeature::ExecutableSectionHashes,
            left_unopened_when_off: nothing_left_unopened,
        })
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        let hashed = hashed_sections(&object)?;
        if hashed.one_over_the_largest_skipped {
            context.reached_silently(Limit::LargestHashedSection);
        }
        Ok(Box::new(Sections(Some(hashed.sections))))
    }

    fn header_check(
        &self,
        from: &Object<'_>,
        _entries: &mut dyn FnMut(ContainerEntry) -> AfterTheEntry,
    ) -> Result<HeaderCheck, ModuleError> {
        Ok(match headers_held(from)? {
            HeadersHeld::Whole => HeaderCheck::HoldsToTheEnd,
            HeadersHeld::Damaged => HeaderCheck::LeavesOut(LeftOutOfAFind::ForItsDamage),
            HeadersHeld::NoProgram => HeaderCheck::HoldsNothingOfItsFormat {
                because: "two letters with no Windows program header where they point",
            },
        })
    }

    fn length_it_states(&self, object: &Object<'_>) -> Result<Option<u64>, InputError> {
        where_its_sections_and_certificates_end(object)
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
