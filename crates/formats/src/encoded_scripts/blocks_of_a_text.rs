use debar_image::FoundBy;
use debar_platform::input::InputError;

use crate::accounts::{DecodingEnd, ReadFrom, WhereItLies};
use crate::byte_store::{Production, StoreError};
use crate::context::{LARGEST_OBJECT_LEFT_UNSCANNED, ModuleContext};
use crate::encoded_scripts::block_of_a_text::{Block, BlockRead, HighBytes};
use crate::encoded_scripts::marks_in_a_text::MarksInAText;
use crate::limits::Limit;
use crate::module::{ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes, PartRole};
use crate::object::Object;

const UNITS_TO_BEGIN_A_PART: u64 = 2_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MarkNoBlockFollows {
    IsText,
    IsDamage,
}

pub struct BlocksOfAText<'o> {
    marks: MarksInAText<'o>,
    a_mark_alone: MarkNoBlockFollows,
}

impl<'o> BlocksOfAText<'o> {
    pub fn from(
        text: &Object<'o>,
        at: u64,
        a_mark_alone: MarkNoBlockFollows,
        beyond: &ModuleContext,
    ) -> Self {
        Self {
            a_mark_alone,
            marks: MarksInAText::from(text.clone().read_again_and_metered_by(beyond.work()), at),
        }
    }

    pub fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let Some(mut beyond) = context.beyond_the_reference() else {
            return Ok(None);
        };
        let script = self.next_script(&mut beyond);
        if self.a_mark_alone == MarkNoBlockFollows::IsDamage
            && self.marks.passed_a_mark_no_block_follows()
        {
            beyond.reached_silently(Limit::DamagedStructure);
        }
        let limit = match script {
            Ok(Some(part)) => {
                let owed = beyond.content_owed();
                context.name_what_was_left_out_of(beyond);
                return Ok(Some(owed.handed_on_as(part)));
            }
            Ok(None) => {
                context.name_what_was_left_out_of(beyond);
                return Ok(None);
            }
            Err(ModuleError::Store(StoreError::Refused(limit))) => limit,
            Err(ModuleError::Input(InputError::WorkSpent)) if !context.scan_stopped() => {
                Limit::AddedScanTime
            }
            Err(error) => return Err(error),
        };
        self.marks.go_on_from(u64::MAX);
        let owed = beyond.content_owed();
        beyond.left_out_under(limit).settles(owed);
        context.name_what_was_left_out_of(beyond);
        Ok(None)
    }

    fn next_script(&mut self, beyond: &mut ModuleContext) -> Result<Option<Part<'o>>, ModuleError> {
        while let Some((mark, block)) = self.marks.next_block()? {
            if let Some(limit) = beyond.no_place_beyond_the_reference() {
                return Err(ModuleError::Store(StoreError::Refused(limit)));
            }
            let (read, script) = self.decoded(block, beyond)?;
            self.marks.go_on_from(read.ends_at);
            if !read.is_whole {
                beyond.reached_silently(Limit::DamagedStructure);
            }
            if script.length() == 0 {
                continue;
            }
            if script.length() > LARGEST_OBJECT_LEFT_UNSCANNED {
                self.marks
                    .text()
                    .work()
                    .charge_within_the_budget(UNITS_TO_BEGIN_A_PART)?;
            }
            let mut lies = WhereItLies::noted_in(beyond.accounts());
            lies.read_on_from(ObjectWindow {
                offset: mark.at,
                length: read.ends_at.saturating_sub(mark.at),
            });
            return Ok(Some(Part {
                bytes: PartBytes::Decoded {
                    kept: script.finished(),
                    from: ReadFrom::TheObject(Box::new(lies)),
                    ended: if read.is_whole {
                        DecodingEnd::WhereTheFormatEndsIt
                    } else {
                        DecodingEnd::BeforeIt
                    },
                },
                role: PartRole::Child {
                    kind: None,
                    found_by: FoundBy::DebarAlone,
                },
            }));
        }
        Ok(None)
    }

    fn decoded(
        &mut self,
        block: Block,
        beyond: &ModuleContext,
    ) -> Result<(BlockRead, Box<dyn Production>), ModuleError> {
        let alone = self.decoded_with(block, HighBytes::StandAlone, beyond)?;
        if alone.0.is_whole || !alone.0.held_a_high_byte || !block.is_in_one_byte_characters() {
            return Ok(alone);
        }
        drop(alone);
        let in_pairs = self.decoded_with(block, HighBytes::LeadPairs, beyond)?;
        if in_pairs.0.is_whole {
            return Ok(in_pairs);
        }
        drop(in_pairs);
        self.decoded_with(block, HighBytes::StandAlone, beyond)
    }

    fn decoded_with(
        &mut self,
        block: Block,
        high_bytes: HighBytes,
        beyond: &ModuleContext,
    ) -> Result<(BlockRead, Box<dyn Production>), ModuleError> {
        let mut script = beyond.produce()?;
        let read = block.decode(self.marks.characters(), high_bytes, Some(script.as_mut()))?;
        Ok((read, script))
    }
}
