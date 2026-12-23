use std::collections::VecDeque;

use debar_image::FoundBy;

use crate::accounts::AfterTheWindow;
use crate::context::{LARGEST_OBJECT_LEFT_UNSCANNED, ModuleContext};
use crate::module::{ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes, PartRole};

const GAPS_LISTED_AT_ONCE: usize = 1024;

pub struct Gaps {
    looked_in: ObjectWindow,
    listed: VecDeque<ObjectWindow>,
}

impl Gaps {
    pub const fn in_the_window(looked_in: ObjectWindow) -> Self {
        Self {
            looked_in,
            listed: VecDeque::new(),
        }
    }

    pub fn next(&mut self, context: &ModuleContext) -> Result<Option<ObjectWindow>, ModuleError> {
        if self.listed.is_empty() {
            self.list_more(context)?;
        }
        Ok(self.listed.pop_front())
    }

    fn list_more(&mut self, context: &ModuleContext) -> Result<(), ModuleError> {
        let Some(accounts) = context.accounts() else {
            return Ok(());
        };
        if self.looked_in.length == 0 {
            return Ok(());
        }
        let end = self.looked_in.end();
        let mut looked_up_to = end;
        let listed = &mut self.listed;
        accounts.each_gap_in(self.looked_in, &mut |gap| {
            if gap.length > LARGEST_OBJECT_LEFT_UNSCANNED {
                listed.push_back(gap);
            }
            if listed.len() < GAPS_LISTED_AT_ONCE {
                return AfterTheWindow::GoOn;
            }
            looked_up_to = gap.end();
            AfterTheWindow::Stop
        })?;
        self.looked_in = ObjectWindow {
            offset: looked_up_to,
            length: end.saturating_sub(looked_up_to),
        };
        Ok(())
    }
}

pub const fn scanned_by_debar_alone<'o>(window: ObjectWindow) -> ModuleOutput<'o> {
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
