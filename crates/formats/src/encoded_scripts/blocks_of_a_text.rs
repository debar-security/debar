use std::rc::Rc;

use debar_image::FoundBy;
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{DecodingEnd, ReadFrom, WhereItLies};
use crate::byte_store::{Production, StoreError};
use crate::context::{ContentBeingScanned, LARGEST_OBJECT_LEFT_UNSCANNED, ModuleContext};
use crate::encoded_scripts::block_of_a_text::{Block, BlockRead, HighBytes, MarkFound};
use crate::encoded_scripts::marks_in_a_text::MarksInAText;
use crate::encoded_scripts::readings_of_a_block::{ReadInPairs, read_in_pairs};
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
    also_read_in_pairs: Option<(MarkFound, Block)>,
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
            also_read_in_pairs: None,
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
        while let Some((mark, block, high_bytes)) = self.next_to_read()? {
            if let Some(limit) = beyond.no_place_beyond_the_reference() {
                return Err(ModuleError::Store(StoreError::Refused(limit)));
            }
            let (read, script) = match high_bytes {
                HighBytes::StandAlone => self.decoded(mark, block, beyond)?,
                HighBytes::LeadPairs => self.decoded_with(block, high_bytes, beyond)?,
            };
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
            return Ok(Some(script_alone(mark, read, script.finished(), beyond)));
        }
        Ok(None)
    }

    fn next_to_read(&mut self) -> Result<Option<(MarkFound, Block, HighBytes)>, InputError> {
        if let Some((mark, block)) = self.also_read_in_pairs.take() {
            return Ok(Some((mark, block, HighBytes::LeadPairs)));
        }
        let next = self.marks.next_block()?;
        Ok(next.map(|(mark, block)| (mark, block, HighBytes::StandAlone)))
    }

    fn decoded(
        &mut self,
        mark: MarkFound,
        block: Block,
        beyond: &mut ModuleContext,
    ) -> Result<(BlockRead, Box<dyn Production>), ModuleError> {
        let (standing_alone, script) = self.decoded_with(block, HighBytes::StandAlone, beyond)?;
        self.marks.go_on_from(standing_alone.ends_at);
        match read_in_pairs(block, standing_alone, &mut self.marks)? {
            ReadInPairs::No => {}
            ReadInPairs::Instead(block) => {
                drop(script);
                let in_pairs = self.decoded_with(block, HighBytes::LeadPairs, beyond)?;
                self.marks.go_on_from(in_pairs.0.ends_at);
                return Ok(in_pairs);
            }
            ReadInPairs::AsWell(block) => match beyond.content_being_scanned() {
                ContentBeingScanned::Required => self.also_read_in_pairs = Some((mark, block)),
                ContentBeingScanned::Extra => beyond.reached_silently(Limit::DamagedStructure),
            },
        }
        Ok((standing_alone, script))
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

fn script_alone<'o>(
    mark: MarkFound,
    read: BlockRead,
    script: Rc<dyn ObjectBytes>,
    beyond: &ModuleContext,
) -> Part<'o> {
    let mut lies = WhereItLies::noted_in(beyond.accounts());
    lies.read_on_from(ObjectWindow {
        offset: mark.at,
        length: read.ends_at.saturating_sub(mark.at),
    });
    Part {
        bytes: PartBytes::Decoded {
            kept: script,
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
    }
}
