use crate::context::ModuleContext;
use crate::limits::Limit;

#[derive(Debug, Clone, Copy, Default)]
pub struct WhatWasLeft {
    pub the_text_shows_data: bool,
    pub a_block_is_damaged: bool,
    pub data_was_not_decoded: bool,
}

impl WhatWasLeft {
    pub fn is_data_no_decoder_takes(self) -> bool {
        self.the_text_shows_data && self.data_was_not_decoded
    }

    pub fn names_its_damage(self, beyond: &mut ModuleContext) {
        if self.the_text_shows_data && self.a_block_is_damaged {
            beyond.reached_silently(Limit::DamagedStructure);
        }
    }
}
