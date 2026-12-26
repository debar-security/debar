use debar_image::FoundBy;

use crate::beyond_the_reference::{contained_beyond_the_reference, read_beyond_the_reference};
use crate::context::ModuleContext;
use crate::flash::tags::{Carried, Tags};
use crate::limits::Limit;
use crate::module::{
    ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes, PartRole, PartSource,
};
use crate::object::Object;

const UNITS_TO_BEGIN_A_PART: u64 = 2_000;

pub struct CarriedFiles<'o> {
    file: Object<'o>,
    tags: Option<Tags>,
}

impl<'o> CarriedFiles<'o> {
    pub fn of(file: &Object<'o>, context: &mut ModuleContext) -> Result<Self, ModuleError> {
        let file = read_beyond_the_reference(file, context);
        let tags = if context.content_the_reference_passes_over_is_scanned() {
            let read = Tags::of(&file).map_err(ModuleError::Input);
            contained_beyond_the_reference(FoundBy::DebarAlone, read, context)?.flatten()
        } else {
            None
        };
        Ok(Self { file, tags })
    }

    fn next_carried(&mut self) -> Result<Option<Carried>, ModuleError> {
        let Some(tags) = &mut self.tags else {
            return Ok(None);
        };
        let carried = tags.next_carried(&self.file)?;
        if carried.is_some() {
            self.file
                .work()
                .charge_within_the_budget(UNITS_TO_BEGIN_A_PART)?;
        }
        Ok(carried)
    }
}

impl<'o> PartSource<'o> for CarriedFiles<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let read = self.next_carried();
        let carried = contained_beyond_the_reference(FoundBy::DebarAlone, read, context)?.flatten();
        if carried.is_some_and(|carried| carried.is_cut_short) {
            context.reached_beyond_the_reference(Limit::DamagedStructure);
        }
        Ok(carried.map(|carried| part_in_place(carried.lies)))
    }
}

fn part_in_place<'o>(window: ObjectWindow) -> ModuleOutput<'o> {
    ModuleOutput::Part(Part {
        bytes: PartBytes::Window {
            offset: window.offset,
            length: window.length,
        },
        role: PartRole::Child {
            kind: None,
            found_by: FoundBy::DebarAlone,
        },
    })
}
