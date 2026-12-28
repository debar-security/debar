use std::collections::VecDeque;
use std::rc::Rc;

use debar_image::FoundBy;
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{DecodingEnd, ReadFrom, WhereItLies};
use crate::byte_store::{Production, StoreError};
use crate::context::{ContentBeingScanned, LARGEST_OBJECT_LEFT_UNSCANNED, ModuleContext};
use crate::encoded_scripts::block_of_a_text::{Block, MarkFound};
use crate::encoded_scripts::marks_in_a_text::MarksInAText;
use crate::encoded_scripts::readings_of_a_block::readings_of;
use crate::encoded_scripts::script_of_a_block::{ScriptRead, script_of};
use crate::encoded_scripts::splitting_rule::SplittingRule;
use crate::limits::Limit;
use crate::module::{ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes, PartRole};
use crate::object::Object;

const UNITS_TO_BEGIN_A_PART: u64 = 2_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MarkNoBlockFollows {
    IsText,
    IsDamage,
}

struct ReadingLeft {
    mark: MarkFound,
    block: Block,
    rule: SplittingRule,
}

pub struct BlocksOfAText<'o> {
    marks: MarksInAText<'o>,
    a_mark_alone: MarkNoBlockFollows,
    also_whole_split_by: VecDeque<ReadingLeft>,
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
            also_whole_split_by: VecDeque::new(),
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
        while let Some((mark, block, already_known)) = self.next_to_read()? {
            if let Some(limit) = beyond.no_place_beyond_the_reference() {
                return Err(ModuleError::Store(StoreError::Refused(limit)));
            }
            let (read, script) = match already_known {
                Some(rule) => self.decoded_with(block, rule, beyond)?,
                None => self.decoded(mark, block, beyond)?,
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

    fn next_to_read(
        &mut self,
    ) -> Result<Option<(MarkFound, Block, Option<SplittingRule>)>, InputError> {
        if let Some(ReadingLeft { mark, block, rule }) = self.also_whole_split_by.pop_front() {
            return Ok(Some((mark, block, Some(rule))));
        }
        let next = self.marks.next_block()?;
        Ok(next.map(|(mark, block)| (mark, block, None)))
    }

    fn decoded(
        &mut self,
        mark: MarkFound,
        block: Block,
        beyond: &mut ModuleContext,
    ) -> Result<(ScriptRead, Box<dyn Production>), ModuleError> {
        let (each_byte_alone, script) =
            self.decoded_with(block, SplittingRule::EachByteAlone, beyond)?;
        let readings = readings_of(block, each_byte_alone, self.marks.characters())?;
        self.marks.go_on_from(readings.go_on_at(each_byte_alone));
        if readings.another_may_go_on {
            beyond.reached_silently(Limit::DamagedStructure);
        }
        let Some((first, others)) = readings.whole.split_first() else {
            return Ok((each_byte_alone, script));
        };
        match beyond.content_being_scanned() {
            ContentBeingScanned::Required => {
                self.also_whole_split_by
                    .extend(others.iter().map(|other| ReadingLeft {
                        mark,
                        block,
                        rule: other.rule,
                    }));
            }
            ContentBeingScanned::Extra if others.is_empty() => {}
            ContentBeingScanned::Extra => beyond.reached_silently(Limit::DamagedStructure),
        }
        if first.rule == SplittingRule::EachByteAlone {
            return Ok((each_byte_alone, script));
        }
        drop(script);
        self.decoded_with(block, first.rule, beyond)
    }

    fn decoded_with(
        &mut self,
        block: Block,
        rule: SplittingRule,
        beyond: &ModuleContext,
    ) -> Result<(ScriptRead, Box<dyn Production>), ModuleError> {
        let mut script = beyond.produce()?;
        let read = script_of(block, self.marks.characters(), rule, Some(script.as_mut()))?;
        Ok((read, script))
    }
}

fn script_alone<'o>(
    mark: MarkFound,
    read: ScriptRead,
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
