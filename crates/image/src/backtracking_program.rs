use std::collections::BTreeMap;

use zerocopy::little_endian::U32;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::expression_survey::ExpressionSurvey;
use crate::expression_tree::{
    Assertion, CaseFolding, ExpressionTree, Greed, LookDirection, NeededByte, TreeCondition,
    TreeConditional, TreeRepetition,
};
use crate::model::ByteSet;
use crate::what_may_follow::WhatFollows;

pub const LARGEST_BACKTRACKING_PROGRAM: usize = 65_536;
pub const MOST_CAPTURE_GROUPS: u32 = 1_000;
const NO_MAXIMUM: u32 = u32::MAX;
const FILTERS_START_BYTES: u8 = 1;
const NAMES_A_NEEDED_BYTE: u8 = 2;

const OP_MATCH: u8 = 1;
const OP_BYTE: u8 = 2;
const OP_SPLIT: u8 = 3;
const OP_JUMP: u8 = 4;
const OP_SAVE: u8 = 5;
const OP_ASSERT: u8 = 6;
const OP_BACKREFERENCE: u8 = 7;
const OP_REPEAT_BYTE: u8 = 8;
const OP_LOOK: u8 = 9;
const OP_ATOMIC: u8 = 10;
const OP_MARK: u8 = 11;
const OP_CHECK_PROGRESS: u8 = 12;
const OP_STEP_BACK: u8 = 13;
const OP_CAPTURE_FROM: u8 = 14;
const OP_JUMP_UNLESS_CAPTURED: u8 = 15;
const OP_ENDS_WHERE_IT_LOOKS_FROM: u8 = 16;
const OP_CALL: u8 = 17;
const OP_KEEP: u8 = 18;
const OP_END_OF_THE_CALLED: u8 = 19;
const OP_JUMP_UNLESS_CALLED: u8 = 20;
const OP_JUMP_UNLESS_IN_A_CALL: u8 = 21;
const OP_CONDITION: u8 = 22;
const OP_JUMP_IF_CAPTURED_EMPTY: u8 = 23;

const LOOK_NEGATED: u8 = 1;
const FOLDS_ASCII_LETTERS: u8 = 1;
const FOLDS_LATIN_ONE_LETTERS: u8 = 2;
const GREED_GREEDY: u8 = 1;
const GREED_LAZY: u8 = 2;
const GREED_POSSESSIVE: u8 = 3;
const GREED_GREEDY_KEPT_WHOLE: u8 = 4;
const GREED_LAZY_KEPT_WHOLE: u8 = 5;

#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
struct Header {
    instruction_count: U32,
    set_count: U32,
    range_count: U32,
    capture_groups: U32,
    register_count: U32,
    start_bytes: [u8; 32],
    needed_set: U32,
    least_before_the_needed: U32,
    shortest_match: U32,
    flags: u8,
    reserved: [u8; 7],
}

#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned, Clone, Copy)]
#[repr(C)]
struct InstructionEntry {
    op: u8,
    flag: u8,
    reserved: [u8; 2],
    a: U32,
    b: U32,
}

#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned, Clone, Copy)]
#[repr(C)]
struct RangeEntry {
    min: U32,
    max: U32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BacktrackingNotCompiled {
    TooLarge,
    TooManyGroups,
    UnboundedLookbehind,
    CallOfNoGroup,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BacktrackingProgramMalformed;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RepeatedByte {
    pub set: u32,
    pub min: u32,
    pub max: Option<u32>,
    pub greed: Greed,
    pub written: Greed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Instruction {
    Match,
    Byte { set: u32 },
    Split { first: u32, second: u32 },
    Jump { to: u32 },
    Save { slot: u32 },
    Assert(Assertion),
    Backreference { group: u32, folding: CaseFolding },
    RepeatByte(RepeatedByte),
    Mark { register: u32 },
    CheckProgress { register: u32, loop_head: u32 },
    StepBack { shortest: u32, longest: u32 },
    CaptureFrom { group: u32, register: u32 },
    JumpUnlessCaptured { group: u32, to: u32 },
    JumpIfCapturedEmpty { group: u32, to: u32 },
    Frame(FrameInstruction),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameInstruction {
    Look { negated: bool, continuation: u32 },
    EndsWhereItLooksFrom,
    Atomic { continuation: u32 },
    Call { body: u32, group: u32 },
    Keep { first_slot: u32, count: u32 },
    EndOfTheCalled { group: u32 },
    JumpUnlessCalled { group: u32, to: u32 },
    JumpUnlessInACall { to: u32 },
    Condition { matched: u32, failed: u32 },
}

pub fn compile_backtracking(tree: &ExpressionTree) -> Result<Vec<u8>, BacktrackingNotCompiled> {
    let survey = ExpressionSurvey::of(tree);
    if survey.highest_group > MOST_CAPTURE_GROUPS {
        return Err(BacktrackingNotCompiled::TooManyGroups);
    }
    let mut compiler = Compiler {
        instructions: Vec::new(),
        sets: Vec::new(),
        places_of_sets: BTreeMap::new(),
        ranges: Vec::new(),
        capture_groups: survey.highest_group.saturating_add(1),
        registers: 0,
        captured_within: CapturedWithin::NOTHING,
        called_groups: BTreeMap::new(),
        calls: Vec::new(),
        survey,
    };
    compiler.tree(tree, WhatFollows::SureToMatch)?;
    compiler.emit(OP_MATCH, 0, 0, 0)?;
    compiler.join_the_calls()?;
    let shortest_match = tree.shortest_match();
    let filters = shortest_match > 0;
    let start_bytes = if filters {
        ByteSet::of((0..=u8::MAX).filter(|byte| tree.can_start_with(*byte)))
    } else {
        ByteSet::of(0..=u8::MAX)
    };
    let needed = tree.byte_every_match_needs();
    let needed_set = match needed {
        Some(NeededByte { set, .. }) => compiler.set(&set)?,
        None => 0,
    };
    let mut flags = 0;
    if filters {
        flags |= FILTERS_START_BYTES;
    }
    if needed.is_some() {
        flags |= NAMES_A_NEEDED_BYTE;
    }
    let header = Header {
        instruction_count: U32::new(count(compiler.instructions.len())?),
        set_count: U32::new(count(compiler.sets.len())?),
        range_count: U32::new(count(compiler.ranges.len())?),
        capture_groups: U32::new(compiler.capture_groups),
        register_count: U32::new(compiler.registers),
        start_bytes: start_bytes.0,
        needed_set: U32::new(needed_set),
        least_before_the_needed: U32::new(needed.map_or(0, |needed| needed.least_before)),
        shortest_match: U32::new(shortest_match),
        flags,
        reserved: [0; 7],
    };
    let mut bytes = header.as_bytes().to_vec();
    bytes.extend_from_slice(compiler.instructions.as_bytes());
    for set in &compiler.sets {
        bytes.extend_from_slice(&set.0);
    }
    bytes.extend_from_slice(compiler.ranges.as_bytes());
    Ok(bytes)
}

fn count(length: usize) -> Result<u32, BacktrackingNotCompiled> {
    u32::try_from(length).map_err(|_| BacktrackingNotCompiled::TooLarge)
}

#[derive(Clone, Copy)]
struct CapturedWithin {
    lowest: u32,
    highest: u32,
}

impl CapturedWithin {
    const NOTHING: Self = Self {
        lowest: u32::MAX,
        highest: 0,
    };

    fn and(self, other: Self) -> Self {
        Self {
            lowest: self.lowest.min(other.lowest),
            highest: self.highest.max(other.highest),
        }
    }

    const fn count(self) -> u32 {
        self.highest.saturating_add(1).saturating_sub(self.lowest)
    }
}

#[derive(Clone, Copy)]
struct CalledGroup {
    body: u32,
    captured_within: CapturedWithin,
    first_register: u32,
    registers: u32,
}

struct Compiler<'t> {
    instructions: Vec<InstructionEntry>,
    sets: Vec<ByteSet>,
    places_of_sets: BTreeMap<ByteSet, u32>,
    ranges: Vec<RangeEntry>,
    capture_groups: u32,
    registers: u32,
    captured_within: CapturedWithin,
    called_groups: BTreeMap<u32, CalledGroup>,
    calls: Vec<(u32, u32)>,
    survey: ExpressionSurvey<'t>,
}

impl<'t> Compiler<'t> {
    fn here(&self) -> Result<u32, BacktrackingNotCompiled> {
        count(self.instructions.len())
    }

    fn emit(&mut self, op: u8, flag: u8, a: u32, b: u32) -> Result<u32, BacktrackingNotCompiled> {
        let at = self.here()?;
        if self.instructions.len() >= LARGEST_BACKTRACKING_PROGRAM {
            return Err(BacktrackingNotCompiled::TooLarge);
        }
        self.instructions.push(InstructionEntry {
            op,
            flag,
            reserved: [0; 2],
            a: U32::new(a),
            b: U32::new(b),
        });
        Ok(at)
    }

    fn patch(&mut self, at: u32, a: Option<u32>, b: Option<u32>) {
        if let Some(entry) = usize::try_from(at)
            .ok()
            .and_then(|at| self.instructions.get_mut(at))
        {
            if let Some(a) = a {
                entry.a = U32::new(a);
            }
            if let Some(b) = b {
                entry.b = U32::new(b);
            }
        }
    }

    fn set(&mut self, set: &ByteSet) -> Result<u32, BacktrackingNotCompiled> {
        if let Some(place) = self.places_of_sets.get(set) {
            return Ok(*place);
        }
        let place = count(self.sets.len())?;
        self.sets.push(*set);
        self.places_of_sets.insert(*set, place);
        Ok(place)
    }

    fn range(&mut self, min: u32, max: Option<u32>) -> Result<u32, BacktrackingNotCompiled> {
        self.ranges.push(RangeEntry {
            min: U32::new(min),
            max: U32::new(max.unwrap_or(NO_MAXIMUM)),
        });
        count(self.ranges.len().saturating_sub(1))
    }

    fn register(&mut self) -> u32 {
        let register = self.registers;
        self.registers = self.registers.saturating_add(1);
        register
    }

    fn tree(
        &mut self,
        tree: &'t ExpressionTree,
        follows: WhatFollows,
    ) -> Result<(), BacktrackingNotCompiled> {
        match tree {
            ExpressionTree::Empty => Ok(()),
            ExpressionTree::Defined(item) => self.define(&[item]),
            ExpressionTree::Conditional(conditional) => self.conditional(conditional, follows),
            ExpressionTree::Call { group } => {
                let call = self.emit(OP_CALL, 0, 0, *group)?;
                self.calls.push((call, *group));
                Ok(())
            }
            ExpressionTree::MatchStart => self.emit(OP_SAVE, 0, 0, 0).map(drop),
            ExpressionTree::Byte(set) => {
                let set = self.set(set)?;
                self.emit(OP_BYTE, 0, set, 0).map(drop)
            }
            ExpressionTree::Concat(items) => {
                let mut behind_each: Vec<WhatFollows> = items
                    .iter()
                    .rev()
                    .scan(follows, |behind, item| {
                        let this = *behind;
                        *behind = behind.behind(item);
                        Some(this)
                    })
                    .collect();
                behind_each.reverse();
                for (item, follows) in items.iter().zip(behind_each) {
                    self.tree(item, follows)?;
                }
                Ok(())
            }
            ExpressionTree::Alternation(branches) => self.alternation(branches, follows),
            ExpressionTree::Repetition(repetition) => self.repetition(repetition, follows),
            ExpressionTree::Capture { group, item } => self.capture(*group, item, follows),
            ExpressionTree::Backreference { group, folding } => {
                self.backreference(*group, *folding).map(drop)
            }
            ExpressionTree::BackreferenceToTheFirstCaptured { groups, folding } => {
                self.backreference_to_the_first_captured(groups, *folding)
            }
            ExpressionTree::Assertion(assertion) => self
                .emit(OP_ASSERT, 0, assertion_code(*assertion), 0)
                .map(drop),
            ExpressionTree::Lookaround {
                direction,
                negated,
                item,
            } => {
                let flag = if *negated { LOOK_NEGATED } else { 0 };
                let look = self.emit(OP_LOOK, flag, 0, 0)?;
                self.looking(*direction, item)?;
                let continuation = self.here()?;
                self.patch(look, Some(continuation), None);
                Ok(())
            }
            ExpressionTree::Atomic(item) => self.atomic(item),
        }
    }

    fn capture(
        &mut self,
        group: u32,
        item: &'t ExpressionTree,
        follows: WhatFollows,
    ) -> Result<(), BacktrackingNotCompiled> {
        let around = std::mem::replace(&mut self.captured_within, CapturedWithin::NOTHING);
        let captures_where_it_ends = self.survey.is_captured_where_it_ends(group);
        let start = group.saturating_mul(2);
        let is_the_whole = group == 0;
        let register = if is_the_whole {
            0
        } else if captures_where_it_ends {
            let register = self.register();
            self.emit(OP_MARK, 0, register, 0)?;
            register
        } else {
            self.emit(OP_SAVE, 0, start, 0)?;
            0
        };
        let is_called =
            self.survey.is_called(group, item) && !self.called_groups.contains_key(&group);
        if is_called {
            let body = self.here()?;
            let first_register = self.registers;
            self.tree(item, WhatFollows::anything())?;
            self.emit(OP_END_OF_THE_CALLED, 0, group, 0)?;
            self.called_groups.insert(
                group,
                CalledGroup {
                    body,
                    captured_within: self.captured_within,
                    first_register,
                    registers: self.registers.saturating_sub(first_register),
                },
            );
        } else {
            self.tree(item, follows)?;
        }
        self.captured_within = self.captured_within.and(around);
        if is_the_whole {
            return Ok(());
        }
        self.captured_within = self.captured_within.and(CapturedWithin {
            lowest: group,
            highest: group,
        });
        if captures_where_it_ends {
            self.emit(OP_CAPTURE_FROM, 0, group, register).map(drop)
        } else {
            self.emit(OP_SAVE, 0, start.saturating_add(1), 0).map(drop)
        }
    }

    fn join_the_calls(&mut self) -> Result<(), BacktrackingNotCompiled> {
        let mut entrances = BTreeMap::new();
        for (call, group) in std::mem::take(&mut self.calls) {
            let entrance = if let Some(entrance) = entrances.get(&group) {
                *entrance
            } else {
                let entrance = self.entrance_of(group)?;
                entrances.insert(group, entrance);
                entrance
            };
            self.patch(call, Some(entrance), None);
        }
        Ok(())
    }

    fn entrance_of(&mut self, group: u32) -> Result<u32, BacktrackingNotCompiled> {
        let called = *self
            .called_groups
            .get(&group)
            .ok_or(BacktrackingNotCompiled::CallOfNoGroup)?;
        let entrance = self.here()?;
        let captures = called.captured_within.count();
        if captures > 0 {
            let first = called.captured_within.lowest.saturating_mul(2);
            self.emit(OP_KEEP, 0, first, captures.saturating_mul(2))?;
        }
        if called.registers > 0 {
            let first = self
                .capture_groups
                .saturating_mul(2)
                .saturating_add(called.first_register);
            self.emit(OP_KEEP, 0, first, called.registers)?;
        }
        self.emit(OP_JUMP, 0, called.body, 0)?;
        Ok(entrance)
    }

    fn define(&mut self, items: &[&'t ExpressionTree]) -> Result<(), BacktrackingNotCompiled> {
        if self.survey.has_no_call() {
            return Ok(());
        }
        let jump = self.emit(OP_JUMP, 0, 0, 0)?;
        let defined_from = self.here()?;
        for item in items {
            self.define_the_called(item)?;
        }
        if self.here()? == defined_from {
            self.instructions.pop();
            return Ok(());
        }
        self.end_at_here(&[jump])
    }

    fn define_the_called(
        &mut self,
        item: &'t ExpressionTree,
    ) -> Result<(), BacktrackingNotCompiled> {
        match item {
            ExpressionTree::Capture { group, item: body } => {
                if self.survey.is_called(*group, body) && !self.called_groups.contains_key(group) {
                    self.tree(item, WhatFollows::anything())
                } else {
                    self.define_the_called(body)
                }
            }
            ExpressionTree::Concat(items) | ExpressionTree::Alternation(items) => items
                .iter()
                .try_for_each(|item| self.define_the_called(item)),
            ExpressionTree::Repetition(repetition) => self.define_the_called(&repetition.item),
            ExpressionTree::Atomic(item)
            | ExpressionTree::Defined(item)
            | ExpressionTree::Lookaround { item, .. } => self.define_the_called(item),
            ExpressionTree::Conditional(conditional) => {
                if let TreeCondition::Look { item, .. } = &conditional.condition {
                    self.define_the_called(item)?;
                }
                conditional
                    .branches()
                    .try_for_each(|branch| self.define_the_called(branch))
            }
            ExpressionTree::Empty
            | ExpressionTree::Byte(_)
            | ExpressionTree::Backreference { .. }
            | ExpressionTree::BackreferenceToTheFirstCaptured { .. }
            | ExpressionTree::Call { .. }
            | ExpressionTree::MatchStart
            | ExpressionTree::Assertion(_) => Ok(()),
        }
    }

    fn conditional(
        &mut self,
        conditional: &'t TreeConditional,
        follows: WhatFollows,
    ) -> Result<(), BacktrackingNotCompiled> {
        let (yes, no) = (&conditional.yes, conditional.no.as_ref());
        let jumps_to_no = match &conditional.condition {
            TreeCondition::Decided(holds) => {
                let (taken, left) = if *holds {
                    (Some(yes), no)
                } else {
                    (no, Some(yes))
                };
                if let Some(left) = left {
                    self.define(&[left])?;
                }
                return taken.map_or(Ok(()), |taken| self.tree(taken, follows));
            }
            TreeCondition::Captured(groups) => {
                self.unless_one_holds(OP_JUMP_UNLESS_CAPTURED, groups)?
            }
            TreeCondition::InACallOf(groups) => {
                self.unless_one_holds(OP_JUMP_UNLESS_CALLED, groups)?
            }
            TreeCondition::InACall => self.unless_one_holds(OP_JUMP_UNLESS_IN_A_CALL, &[0])?,
            TreeCondition::Look {
                direction,
                negated,
                item,
            } => {
                return self.conditional_look(*direction, *negated, item, (yes, no), follows);
            }
        };
        self.tree(yes, follows)?;
        let past_no = self.emit(OP_JUMP, 0, 0, 0)?;
        let at_no = self.here()?;
        self.patch(jumps_to_no, None, Some(at_no));
        if let Some(no) = no {
            self.tree(no, follows)?;
        }
        self.end_at_here(&[past_no])
    }

    fn unless_one_holds(
        &mut self,
        jump_unless: u8,
        groups: &[u32],
    ) -> Result<u32, BacktrackingNotCompiled> {
        let (last, others) = groups
            .split_last()
            .ok_or(BacktrackingNotCompiled::CallOfNoGroup)?;
        let mut jumps_to_yes = Vec::new();
        for group in others {
            let test = self.emit(jump_unless, 0, *group, 0)?;
            jumps_to_yes.push(self.emit(OP_JUMP, 0, 0, 0)?);
            let next = self.here()?;
            self.patch(test, None, Some(next));
        }
        let last = self.emit(jump_unless, 0, *last, 0)?;
        self.end_at_here(&jumps_to_yes)?;
        Ok(last)
    }

    fn conditional_look(
        &mut self,
        direction: LookDirection,
        negated: bool,
        item: &'t ExpressionTree,
        (yes, no): (&'t ExpressionTree, Option<&'t ExpressionTree>),
        follows: WhatFollows,
    ) -> Result<(), BacktrackingNotCompiled> {
        let condition = self.emit(OP_CONDITION, 0, 0, 0)?;
        self.looking(direction, item)?;
        let at_yes = self.here()?;
        self.tree(yes, follows)?;
        let past_no = self.emit(OP_JUMP, 0, 0, 0)?;
        let at_no = self.here()?;
        if let Some(no) = no {
            self.tree(no, follows)?;
        }
        let (matched, failed) = if negated {
            (at_no, at_yes)
        } else {
            (at_yes, at_no)
        };
        self.patch(condition, Some(matched), Some(failed));
        self.end_at_here(&[past_no])
    }

    fn looking(
        &mut self,
        direction: LookDirection,
        item: &'t ExpressionTree,
    ) -> Result<(), BacktrackingNotCompiled> {
        match direction {
            LookDirection::Ahead => self.nested(item),
            LookDirection::Behind => self.behind(item),
        }
    }

    fn backreference(
        &mut self,
        group: u32,
        folding: CaseFolding,
    ) -> Result<u32, BacktrackingNotCompiled> {
        let flag = match folding {
            CaseFolding::None => 0,
            CaseFolding::AsciiLetters => FOLDS_ASCII_LETTERS,
            CaseFolding::LatinOneLetters => FOLDS_LATIN_ONE_LETTERS,
        };
        self.emit(OP_BACKREFERENCE, flag, group, 0)
    }

    fn backreference_to_the_first_captured(
        &mut self,
        groups: &[u32],
        folding: CaseFolding,
    ) -> Result<(), BacktrackingNotCompiled> {
        let Some((last, others)) = groups.split_last() else {
            return Ok(());
        };
        let mut jumps_to_end = Vec::new();
        for group in others {
            let test = self.emit(OP_JUMP_UNLESS_CAPTURED, 0, *group, 0)?;
            self.backreference(*group, folding)?;
            jumps_to_end.push(self.emit(OP_JUMP, 0, 0, 0)?);
            let next = self.here()?;
            self.patch(test, None, Some(next));
        }
        self.backreference(*last, folding)?;
        self.end_at_here(&jumps_to_end)
    }

    fn end_at_here(&mut self, jumps: &[u32]) -> Result<(), BacktrackingNotCompiled> {
        let end = self.here()?;
        for jump in jumps {
            self.patch(*jump, Some(end), None);
        }
        Ok(())
    }

    fn nested(&mut self, item: &'t ExpressionTree) -> Result<(), BacktrackingNotCompiled> {
        self.tree(item, WhatFollows::SureToMatch)?;
        self.emit(OP_MATCH, 0, 0, 0).map(drop)
    }

    fn behind(&mut self, item: &'t ExpressionTree) -> Result<(), BacktrackingNotCompiled> {
        let branches = match item {
            ExpressionTree::Alternation(branches) => branches.as_slice(),
            _ => std::slice::from_ref(item),
        };
        let lengths: Vec<_> = branches
            .iter()
            .map(|branch| self.survey.lengths(branch))
            .collect();
        let shortest = lengths.iter().map(|lengths| lengths.shortest).min();
        let shortest = shortest.unwrap_or(0);
        let all_fixed = lengths
            .iter()
            .all(|lengths| lengths.longest == Some(lengths.shortest));
        self.alternatives(branches, |compiler, branch| {
            let longest = compiler
                .survey
                .lengths(branch)
                .longest
                .ok_or(BacktrackingNotCompiled::UnboundedLookbehind)?;
            let nearest = if all_fixed || longest == shortest {
                longest
            } else {
                branch.shortest_match().max(shortest)
            };
            if longest > 0 {
                let range = compiler.range(nearest, Some(longest))?;
                compiler.emit(OP_STEP_BACK, 0, 0, range)?;
            }
            compiler.tree(branch, WhatFollows::anything())?;
            if nearest < longest {
                compiler.emit(OP_ENDS_WHERE_IT_LOOKS_FROM, 0, 0, 0)?;
            }
            Ok(())
        })?;
        self.emit(OP_MATCH, 0, 0, 0).map(drop)
    }

    fn atomic(&mut self, item: &'t ExpressionTree) -> Result<(), BacktrackingNotCompiled> {
        let atomic = self.emit(OP_ATOMIC, 0, 0, 0)?;
        self.nested(item)?;
        let continuation = self.here()?;
        self.patch(atomic, Some(continuation), None);
        Ok(())
    }

    fn alternation(
        &mut self,
        branches: &'t [ExpressionTree],
        follows: WhatFollows,
    ) -> Result<(), BacktrackingNotCompiled> {
        self.alternatives(branches, |compiler, branch| compiler.tree(branch, follows))
    }

    fn alternatives(
        &mut self,
        branches: &'t [ExpressionTree],
        mut compile: impl FnMut(&mut Self, &'t ExpressionTree) -> Result<(), BacktrackingNotCompiled>,
    ) -> Result<(), BacktrackingNotCompiled> {
        let Some((last, rest)) = branches.split_last() else {
            return Ok(());
        };
        let mut jumps_to_end = Vec::new();
        for branch in rest {
            let split = self.emit(OP_SPLIT, 0, 0, 0)?;
            let first = self.here()?;
            compile(self, branch)?;
            jumps_to_end.push(self.emit(OP_JUMP, 0, 0, 0)?);
            let second = self.here()?;
            self.patch(split, Some(first), Some(second));
        }
        compile(self, last)?;
        self.end_at_here(&jumps_to_end)
    }

    fn repetition(
        &mut self,
        repetition: &'t TreeRepetition,
        follows: WhatFollows,
    ) -> Result<(), BacktrackingNotCompiled> {
        if let ExpressionTree::Byte(repeated) = &repetition.item {
            let set = self.set(repeated)?;
            let range = self.range(repetition.min, repetition.max)?;
            let greed = match repetition.greed {
                Greed::Possessive => GREED_POSSESSIVE,
                greed @ (Greed::Greedy | Greed::Lazy) => {
                    let whole = follows.matches_only_behind_the_longest_run(repeated, greed);
                    match (greed, whole) {
                        (Greed::Lazy, true) => GREED_LAZY_KEPT_WHOLE,
                        (Greed::Lazy, false) => GREED_LAZY,
                        (_, true) => GREED_GREEDY_KEPT_WHOLE,
                        (_, false) => GREED_GREEDY,
                    }
                }
            };
            return self.emit(OP_REPEAT_BYTE, greed, set, range).map(drop);
        }
        if says_nothing(&repetition.item) {
            return self.define(&[&repetition.item]);
        }
        if let ExpressionTree::Backreference { group, .. } = &repetition.item {
            let past_what_is_empty = self.emit(OP_JUMP_IF_CAPTURED_EMPTY, 0, *group, 0)?;
            self.repeated(repetition, follows)?;
            let end = self.here()?;
            self.patch(past_what_is_empty, None, Some(end));
            return Ok(());
        }
        self.repeated(repetition, follows)
    }

    fn repeated(
        &mut self,
        repetition: &'t TreeRepetition,
        follows: WhatFollows,
    ) -> Result<(), BacktrackingNotCompiled> {
        if repetition.greed == Greed::Possessive {
            let atomic = self.emit(OP_ATOMIC, 0, 0, 0)?;
            self.copies(repetition, true, WhatFollows::SureToMatch)?;
            self.emit(OP_MATCH, 0, 0, 0)?;
            return self.end_at_here(&[atomic]);
        }
        self.copies(repetition, repetition.greed == Greed::Greedy, follows)
    }

    fn copies(
        &mut self,
        repetition: &'t TreeRepetition,
        greedy: bool,
        follows: WhatFollows,
    ) -> Result<(), BacktrackingNotCompiled> {
        let TreeRepetition { min, max, item, .. } = repetition;
        let around = follows.around_copies(item, *max != Some(*min));
        let ends_in_a_loop = max.is_none() && *min > 0 && item.shortest_match() == 0;
        for still_to_match in (u32::from(ends_in_a_loop)..*min).rev() {
            let follows = if still_to_match == 0 {
                around.the_last_copy_that_must_match
            } else {
                around.an_earlier_copy_that_must_match
            };
            self.tree(item, follows)?;
        }
        let Some(max) = *max else {
            let follows = around.a_copy_with_another_behind_it;
            return if ends_in_a_loop {
                self.at_least_once(item, greedy, follows)
            } else {
                self.star(item, greedy, follows)
            };
        };
        let mut splits = Vec::new();
        for still_allowed in (0..max.saturating_sub(*min)).rev() {
            let split = self.emit(OP_SPLIT, 0, 0, 0)?;
            splits.push((split, self.here()?));
            let follows = if still_allowed == 0 {
                follows
            } else {
                around.a_copy_with_another_behind_it
            };
            self.tree(item, follows)?;
        }
        let end = self.here()?;
        for (split, body) in splits {
            self.patch_choice(split, greedy, body, end);
        }
        Ok(())
    }

    fn patch_choice(&mut self, split: u32, greedy: bool, body: u32, exit: u32) {
        if greedy {
            self.patch(split, Some(body), Some(exit));
        } else {
            self.patch(split, Some(exit), Some(body));
        }
    }

    fn at_least_once(
        &mut self,
        item: &'t ExpressionTree,
        greedy: bool,
        follows: WhatFollows,
    ) -> Result<(), BacktrackingNotCompiled> {
        let register = self.register();
        let body = self.emit(OP_MARK, 0, register, 0)?;
        self.tree(item, follows)?;
        let check = self.emit(OP_CHECK_PROGRESS, 0, register, 0)?;
        let past = self.emit(OP_JUMP, 0, 0, 0)?;
        let split = self.emit(OP_SPLIT, 0, 0, 0)?;
        self.patch(check, None, Some(split));
        let exit = self.here()?;
        self.patch(past, Some(exit), None);
        self.patch_choice(split, greedy, body, exit);
        Ok(())
    }

    fn star(
        &mut self,
        item: &'t ExpressionTree,
        greedy: bool,
        follows: WhatFollows,
    ) -> Result<(), BacktrackingNotCompiled> {
        let head = self.emit(OP_SPLIT, 0, 0, 0)?;
        let body = self.here()?;
        let progress = (item.shortest_match() == 0).then(|| self.register());
        if let Some(register) = progress {
            self.emit(OP_MARK, 0, register, 0)?;
        }
        self.tree(item, follows)?;
        match progress {
            Some(register) => self.emit(OP_CHECK_PROGRESS, 0, register, head)?,
            None => self.emit(OP_JUMP, 0, head, 0)?,
        };
        let exit = self.here()?;
        self.patch_choice(head, greedy, body, exit);
        Ok(())
    }
}

fn says_nothing(tree: &ExpressionTree) -> bool {
    match tree {
        ExpressionTree::Empty | ExpressionTree::Defined(_) => true,
        ExpressionTree::Concat(items) | ExpressionTree::Alternation(items) => {
            items.iter().all(says_nothing)
        }
        ExpressionTree::Repetition(repetition) => says_nothing(&repetition.item),
        ExpressionTree::Atomic(item) => says_nothing(item),
        ExpressionTree::Conditional(conditional) => {
            !matches!(conditional.condition, TreeCondition::Look { .. })
                && conditional.branches().all(says_nothing)
        }
        ExpressionTree::Byte(_)
        | ExpressionTree::Capture { .. }
        | ExpressionTree::Backreference { .. }
        | ExpressionTree::BackreferenceToTheFirstCaptured { .. }
        | ExpressionTree::Call { .. }
        | ExpressionTree::MatchStart
        | ExpressionTree::Assertion(_)
        | ExpressionTree::Lookaround { .. } => false,
    }
}

const fn assertion_code(assertion: Assertion) -> u32 {
    match assertion {
        Assertion::SubjectStart => 1,
        Assertion::SubjectEnd => 2,
        Assertion::SubjectEndOrBeforeFinalNewline => 3,
        Assertion::LineStartNotAtSubjectEnd => 4,
        Assertion::LineEnd => 5,
        Assertion::WordBoundary => 6,
        Assertion::NotWordBoundary => 7,
        Assertion::NotWhereTheMatchStarted => 8,
        Assertion::NotWhereTheSearchStarted => 9,
        Assertion::WhereTheSearchStarted => 10,
    }
}

const fn assertion_of(code: u32) -> Option<Assertion> {
    match code {
        1 => Some(Assertion::SubjectStart),
        2 => Some(Assertion::SubjectEnd),
        3 => Some(Assertion::SubjectEndOrBeforeFinalNewline),
        4 => Some(Assertion::LineStartNotAtSubjectEnd),
        5 => Some(Assertion::LineEnd),
        6 => Some(Assertion::WordBoundary),
        7 => Some(Assertion::NotWordBoundary),
        8 => Some(Assertion::NotWhereTheMatchStarted),
        9 => Some(Assertion::NotWhereTheSearchStarted),
        10 => Some(Assertion::WhereTheSearchStarted),
        _ => None,
    }
}

#[derive(Clone, Copy)]
pub struct BacktrackingProgram<'m> {
    header: &'m Header,
    instructions: &'m [InstructionEntry],
    sets: &'m [[u8; 32]],
    ranges: &'m [RangeEntry],
}

fn malformed<E>(_: E) -> BacktrackingProgramMalformed {
    BacktrackingProgramMalformed
}

impl<'m> BacktrackingProgram<'m> {
    pub fn read(bytes: &'m [u8]) -> Result<Self, BacktrackingProgramMalformed> {
        let (header, rest) = Header::ref_from_prefix(bytes).map_err(malformed)?;
        let length = |value: U32| usize::try_from(value.get()).map_err(malformed);
        let (instructions, rest) = <[InstructionEntry]>::ref_from_prefix_with_elems(
            rest,
            length(header.instruction_count)?,
        )
        .map_err(malformed)?;
        let (sets, rest) =
            <[[u8; 32]]>::ref_from_prefix_with_elems(rest, length(header.set_count)?)
                .map_err(malformed)?;
        let ranges = <[RangeEntry]>::ref_from_bytes_with_elems(rest, length(header.range_count)?)
            .map_err(malformed)?;
        if header.capture_groups.get() > MOST_CAPTURE_GROUPS.saturating_add(1)
            || instructions.len() > LARGEST_BACKTRACKING_PROGRAM
            || usize::try_from(header.register_count.get())
                .map_or(true, |registers| registers > instructions.len())
        {
            return Err(BacktrackingProgramMalformed);
        }
        Ok(Self {
            header,
            instructions,
            sets,
            ranges,
        })
    }

    #[must_use]
    pub fn instruction_count(&self) -> usize {
        self.instructions.len()
    }

    #[must_use]
    pub fn capture_groups(&self) -> u32 {
        self.header.capture_groups.get()
    }

    #[must_use]
    pub fn register_count(&self) -> u32 {
        self.header.register_count.get()
    }

    #[must_use]
    pub fn start_bytes(&self) -> Option<ByteSet> {
        (self.header.flags & FILTERS_START_BYTES != 0).then_some(ByteSet(self.header.start_bytes))
    }

    #[must_use]
    pub const fn shortest_match(&self) -> u32 {
        self.header.shortest_match.get()
    }

    pub fn needed_byte(&self) -> Result<Option<NeededByte>, BacktrackingProgramMalformed> {
        if self.header.flags & NAMES_A_NEEDED_BYTE == 0 {
            return Ok(None);
        }
        Ok(Some(NeededByte {
            set: self.set(self.header.needed_set.get())?,
            least_before: self.header.least_before_the_needed.get(),
        }))
    }

    #[must_use]
    pub const fn set_count(&self) -> usize {
        self.sets.len()
    }

    pub fn set(&self, set: u32) -> Result<ByteSet, BacktrackingProgramMalformed> {
        usize::try_from(set)
            .ok()
            .and_then(|set| self.sets.get(set))
            .map(|set| ByteSet(*set))
            .ok_or(BacktrackingProgramMalformed)
    }

    #[inline]
    pub fn set_contains(&self, set: u32, byte: u8) -> Result<bool, BacktrackingProgramMalformed> {
        Ok(self.set(set)?.contains(byte))
    }

    #[inline]
    #[must_use]
    pub fn set_of_a_byte_instruction(&self, pc: u32) -> Option<&'m [u8; 32]> {
        let entry = self.instructions.get(usize::try_from(pc).ok()?)?;
        if entry.op != OP_BYTE {
            return None;
        }
        self.sets.get(usize::try_from(entry.a.get()).ok()?)
    }

    #[inline]
    pub fn instruction(&self, pc: u32) -> Result<Instruction, BacktrackingProgramMalformed> {
        let entry = usize::try_from(pc)
            .ok()
            .and_then(|pc| self.instructions.get(pc))
            .ok_or(BacktrackingProgramMalformed)?;
        let range = |index: u32| {
            usize::try_from(index)
                .ok()
                .and_then(|index| self.ranges.get(index))
                .map(|range| {
                    let max = range.max.get();
                    (range.min.get(), (max != NO_MAXIMUM).then_some(max))
                })
                .ok_or(BacktrackingProgramMalformed)
        };
        let (a, b) = (entry.a.get(), entry.b.get());
        Ok(match entry.op {
            OP_MATCH => Instruction::Match,
            OP_BYTE => Instruction::Byte { set: a },
            OP_SPLIT => Instruction::Split {
                first: a,
                second: b,
            },
            OP_JUMP => Instruction::Jump { to: a },
            OP_SAVE => Instruction::Save { slot: a },
            OP_ASSERT => Instruction::Assert(assertion_of(a).ok_or(BacktrackingProgramMalformed)?),
            OP_BACKREFERENCE => Instruction::Backreference {
                group: a,
                folding: match entry.flag {
                    0 => CaseFolding::None,
                    FOLDS_ASCII_LETTERS => CaseFolding::AsciiLetters,
                    FOLDS_LATIN_ONE_LETTERS => CaseFolding::LatinOneLetters,
                    _ => return Err(BacktrackingProgramMalformed),
                },
            },
            OP_REPEAT_BYTE => {
                let (min, max) = range(b)?;
                let (greed, written) = match entry.flag {
                    GREED_GREEDY => (Greed::Greedy, Greed::Greedy),
                    GREED_LAZY => (Greed::Lazy, Greed::Lazy),
                    GREED_POSSESSIVE => (Greed::Possessive, Greed::Possessive),
                    GREED_GREEDY_KEPT_WHOLE => (Greed::Possessive, Greed::Greedy),
                    GREED_LAZY_KEPT_WHOLE => (Greed::Possessive, Greed::Lazy),
                    _ => return Err(BacktrackingProgramMalformed),
                };
                Instruction::RepeatByte(RepeatedByte {
                    set: a,
                    min,
                    max,
                    greed,
                    written,
                })
            }
            OP_LOOK => Instruction::Frame(FrameInstruction::Look {
                negated: entry.flag & LOOK_NEGATED != 0,
                continuation: a,
            }),
            OP_ENDS_WHERE_IT_LOOKS_FROM => {
                Instruction::Frame(FrameInstruction::EndsWhereItLooksFrom)
            }
            OP_STEP_BACK => {
                let (shortest, longest) = range(b)?;
                Instruction::StepBack {
                    shortest,
                    longest: longest.ok_or(BacktrackingProgramMalformed)?,
                }
            }
            OP_CAPTURE_FROM => Instruction::CaptureFrom {
                group: a,
                register: b,
            },
            OP_JUMP_UNLESS_CAPTURED => Instruction::JumpUnlessCaptured { group: a, to: b },
            OP_JUMP_IF_CAPTURED_EMPTY => Instruction::JumpIfCapturedEmpty { group: a, to: b },
            OP_CALL => Instruction::Frame(FrameInstruction::Call { body: a, group: b }),
            OP_KEEP => Instruction::Frame(FrameInstruction::Keep {
                first_slot: a,
                count: b,
            }),
            OP_END_OF_THE_CALLED => {
                Instruction::Frame(FrameInstruction::EndOfTheCalled { group: a })
            }
            OP_JUMP_UNLESS_CALLED => {
                Instruction::Frame(FrameInstruction::JumpUnlessCalled { group: a, to: b })
            }
            OP_JUMP_UNLESS_IN_A_CALL => {
                Instruction::Frame(FrameInstruction::JumpUnlessInACall { to: b })
            }
            OP_CONDITION => Instruction::Frame(FrameInstruction::Condition {
                matched: a,
                failed: b,
            }),
            OP_ATOMIC => Instruction::Frame(FrameInstruction::Atomic { continuation: a }),
            OP_MARK => Instruction::Mark { register: a },
            OP_CHECK_PROGRESS => Instruction::CheckProgress {
                register: a,
                loop_head: b,
            },
            _ => return Err(BacktrackingProgramMalformed),
        })
    }
}
