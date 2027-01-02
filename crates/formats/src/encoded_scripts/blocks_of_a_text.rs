use std::collections::VecDeque;
use std::rc::Rc;

use debar_image::FoundBy;
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{DecodingEnd, ReadFrom, WhereItLies};
use crate::byte_store::{Production, StoreError};
use crate::context::{LARGEST_OBJECT_LEFT_UNSCANNED, ModuleContext, PartOutcome};
use crate::encoded_scripts::block_of_a_text::{Block, MarkFound};
use crate::encoded_scripts::marks_in_a_text::MarksInAText;
use crate::encoded_scripts::readings_of_a_block::whole_readings_of;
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
    every_block_is_read: bool,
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
            every_block_is_read: true,
            marks: MarksInAText::from(text.clone().read_again_and_metered_by(beyond.work()), at),
        }
    }

    pub const fn every_block_is_read(&self) -> bool {
        self.every_block_is_read
    }

    pub fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        self.every_block_is_read &= context
            .last_part()
            .is_none_or(PartOutcome::is_taken_by_the_scan);
        let Some(mut beyond) = context.beyond_the_reference() else {
            self.every_block_is_read = false;
            return Ok(None);
        };
        let script = self.next_script(&mut beyond);
        if self.a_mark_alone == MarkNoBlockFollows::IsDamage
            && self.marks.passed_a_mark_no_block_follows()
        {
            self.every_block_is_read = false;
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
        self.every_block_is_read = false;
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
        beyond: &ModuleContext,
    ) -> Result<(ScriptRead, Box<dyn Production>), ModuleError> {
        let (each_byte_alone, script) =
            self.decoded_with(block, SplittingRule::EachByteAlone, beyond)?;
        self.every_block_is_read &= each_byte_alone.is_whole_and_plain();
        let whole = whole_readings_of(block, each_byte_alone, self.marks.characters())?;
        self.marks.go_on_from(each_byte_alone.ends_at);
        let Some((first, others)) = whole.split_first() else {
            return Ok((each_byte_alone, script));
        };
        if !beyond.lies_in_an_encoded_script() {
            self.also_whole_split_by
                .extend(others.iter().map(|other| ReadingLeft {
                    mark,
                    block,
                    rule: other.rule,
                }));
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
