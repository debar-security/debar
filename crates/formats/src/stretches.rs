use debar_platform::input::ObjectBytes;

use crate::context::{ContentBeingScanned, ModuleContext};
use crate::module::{ModuleError, ModuleOutput, PartSource};
use crate::object::Object;

const STRETCHES_HELD_AT_ONCE: u64 = 4;
const STRETCHES_READ_WHOLE: u64 = 2;
const PARTS_OF_A_STRETCH_IN_ITS_OVERLAP: u64 = 16;
const BYTES_OF_THE_WIDEST_CHARACTER_UNIT: u64 = 4;

pub type ViewsOf<'o> = fn(Object<'o>, &mut ModuleContext) -> Box<dyn PartSource<'o> + 'o>;

pub struct InStretches<'o> {
    object: Object<'o>,
    views_of: ViewsOf<'o>,
    next: Option<u64>,
    stretch: u64,
    views: Box<dyn PartSource<'o> + 'o>,
}

pub fn views_in_what_is_held<'o>(
    object: Object<'o>,
    context: &mut ModuleContext,
    views_of: ViewsOf<'o>,
) -> Box<dyn PartSource<'o> + 'o> {
    let stretch = stretch_for(context)
        .filter(|stretch| object.length() > stretch.saturating_mul(STRETCHES_READ_WHOLE));
    match stretch {
        Some(stretch) => Box::new(InStretches {
            object,
            views_of,
            next: Some(0),
            stretch,
            views: Box::new(NoViews),
        }),
        None => views_of(object, context),
    }
}

fn stretch_for(context: &ModuleContext) -> Option<u64> {
    if context.content_being_scanned() == ContentBeingScanned::Required {
        return None;
    }
    let held = context.reading_beyond_the_reference()?.most()?;
    Some(whole_characters(held.checked_div(STRETCHES_HELD_AT_ONCE)?))
        .filter(|stretch| *stretch >= PARTS_OF_A_STRETCH_IN_ITS_OVERLAP)
}

const fn whole_characters(bytes: u64) -> u64 {
    bytes.saturating_sub(bytes % BYTES_OF_THE_WIDEST_CHARACTER_UNIT)
}

struct NoViews;

impl<'o> PartSource<'o> for NoViews {
    fn next(
        &mut self,
        _context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        Ok(None)
    }
}

impl<'o> InStretches<'o> {
    fn next_stretch(&mut self) -> Option<Object<'o>> {
        let from = self.next.take()?;
        let left = self.object.length().checked_sub(from)?;
        let length = left.min(self.stretch);
        if length < left {
            let overlap = self.stretch / PARTS_OF_A_STRETCH_IN_ITS_OVERLAP;
            self.next = from
                .checked_add(length)
                .map(|end| end.saturating_sub(whole_characters(overlap)));
        }
        self.object.window(from, length)
    }
}

impl<'o> PartSource<'o> for InStretches<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        loop {
            if let Some(output) = self.views.next(context)? {
                return Ok(Some(output));
            }
            let Some(stretch) = self.next_stretch() else {
                return Ok(None);
            };
            self.views = (self.views_of)(stretch, context);
        }
    }
}
