use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

use crate::expression_tree::{ExpressionTree, LONGEST_LINE_BREAK, TreeCondition};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MatchLengths {
    pub shortest: u32,
    pub longest: Option<u32>,
}

impl MatchLengths {
    const NONE: Self = Self {
        shortest: 0,
        longest: Some(0),
    };

    const UNKNOWN: Self = Self {
        shortest: 0,
        longest: None,
    };

    fn then(self, next: Self) -> Self {
        Self {
            shortest: self.shortest.saturating_add(next.shortest),
            longest: self
                .longest
                .zip(next.longest)
                .and_then(|(first, second)| first.checked_add(second)),
        }
    }

    fn or(self, other: Self) -> Self {
        Self {
            shortest: self.shortest.min(other.shortest),
            longest: self
                .longest
                .zip(other.longest)
                .map(|(first, second)| first.max(second)),
        }
    }

    fn repeated(self, min: u32, max: Option<u32>) -> Self {
        Self {
            shortest: self.shortest.saturating_mul(min),
            longest: match (self.longest, max) {
                (Some(0), _) => Some(0),
                (Some(longest), Some(max)) => longest.checked_mul(max),
                _ => None,
            },
        }
    }
}

#[derive(Default)]
struct Open {
    groups: Vec<u32>,
    outside_the_last_lookaround: usize,
}

enum Step {
    AskFor(u32),
    Measure(u32),
}

#[derive(Default)]
pub struct ExpressionSurvey<'t> {
    pub highest_group: u32,
    groups: BTreeMap<u32, &'t ExpressionTree>,
    referred_to_from_within: BTreeSet<u32>,
    called: BTreeSet<u32>,
    measured_with: BTreeMap<u32, BTreeSet<u32>>,
    lengths_of_groups: BTreeMap<u32, MatchLengths>,
    parts_seen: usize,
    parts: BTreeMap<*const ExpressionTree, usize>,
}

impl<'t> ExpressionSurvey<'t> {
    #[must_use]
    pub fn of(tree: &'t ExpressionTree) -> Self {
        let mut survey = Self::default();
        survey.visit(tree, &mut Open::default());
        survey
    }

    #[must_use]
    pub fn is_captured_where_it_ends(&self, group: u32) -> bool {
        !self.called.is_empty() || self.referred_to_from_within.contains(&group)
    }

    #[must_use]
    pub fn is_called(&self, group: u32, item: &ExpressionTree) -> bool {
        self.called.contains(&group)
            && self
                .groups
                .get(&group)
                .is_some_and(|first| std::ptr::eq(*first, item))
    }

    #[must_use]
    pub fn has_no_call(&self) -> bool {
        self.called.is_empty()
    }

    fn note_a_reference(&mut self, group: u32, open: &Open) {
        self.highest_group = self.highest_group.max(group);
        if open.groups.contains(&group) {
            self.referred_to_from_within.insert(group);
        }
    }

    fn refer(&mut self, group: u32, open: &Open) {
        self.note_a_reference(group, open);
        for around in open.groups.iter().skip(open.outside_the_last_lookaround) {
            self.measured_with.entry(*around).or_default().insert(group);
        }
    }

    pub(crate) fn parts_of(&self, tree: &'t ExpressionTree) -> usize {
        self.parts
            .get(&std::ptr::from_ref(tree))
            .copied()
            .unwrap_or(1)
    }

    fn visit(&mut self, tree: &'t ExpressionTree, open: &mut Open) {
        let before = self.parts_seen;
        self.parts_seen = self.parts_seen.saturating_add(1);
        self.visit_what_it_holds(tree, open);
        let parts = self.parts_seen.saturating_sub(before);
        if parts > 1 {
            self.parts.insert(std::ptr::from_ref(tree), parts);
        }
    }

    fn visit_what_it_holds(&mut self, tree: &'t ExpressionTree, open: &mut Open) {
        match tree {
            ExpressionTree::Empty
            | ExpressionTree::Byte(_)
            | ExpressionTree::LineBreakOr(_)
            | ExpressionTree::Assertion(_)
            | ExpressionTree::MatchStart => {}
            ExpressionTree::Call { group } => {
                self.called.insert(*group);
                self.refer(*group, open);
            }
            ExpressionTree::Concat(items) | ExpressionTree::Alternation(items) => {
                for item in items {
                    self.visit(item, open);
                }
            }
            ExpressionTree::Repetition(repetition) => self.visit(&repetition.item, open),
            ExpressionTree::Capture { group, item } => {
                self.highest_group = self.highest_group.max(*group);
                self.groups.entry(*group).or_insert(item);
                open.groups.push(*group);
                self.visit(item, open);
                open.groups.pop();
            }
            ExpressionTree::Backreference { group, .. } => self.refer(*group, open),
            ExpressionTree::BackreferenceToTheFirstCaptured { groups, .. } => {
                for group in groups {
                    self.refer(*group, open);
                }
            }
            ExpressionTree::Conditional(conditional) => {
                match &conditional.condition {
                    TreeCondition::Decided(_)
                    | TreeCondition::InACall
                    | TreeCondition::InACallOf(_) => {}
                    TreeCondition::Captured(groups) => {
                        for group in groups {
                            self.note_a_reference(*group, open);
                        }
                    }
                    TreeCondition::Look { item, .. } => self.visit_apart(item, open),
                }
                for branch in conditional.branches() {
                    self.visit(branch, open);
                }
            }
            ExpressionTree::Lookaround { item, .. } | ExpressionTree::Defined(item) => {
                self.visit_apart(item, open);
            }
            ExpressionTree::Atomic(item) | ExpressionTree::Written { item, .. } => {
                self.visit(item, open);
            }
        }
    }

    fn visit_apart(&mut self, item: &'t ExpressionTree, open: &mut Open) {
        let around = open.outside_the_last_lookaround;
        open.outside_the_last_lookaround = open.groups.len();
        self.visit(item, open);
        open.outside_the_last_lookaround = around;
    }

    pub fn lengths(&mut self, tree: &'t ExpressionTree) -> MatchLengths {
        match tree {
            ExpressionTree::Empty
            | ExpressionTree::Assertion(_)
            | ExpressionTree::Lookaround { .. }
            | ExpressionTree::MatchStart
            | ExpressionTree::Defined(_) => MatchLengths::NONE,
            ExpressionTree::Conditional(conditional) => conditional
                .branches()
                .map(|branch| self.lengths(branch))
                .reduce(MatchLengths::or)
                .unwrap_or(MatchLengths::NONE),
            ExpressionTree::BackreferenceToTheFirstCaptured { .. } => MatchLengths::UNKNOWN,
            ExpressionTree::Byte(_) => MatchLengths {
                shortest: 1,
                longest: Some(1),
            },
            ExpressionTree::LineBreakOr(_) => MatchLengths {
                shortest: 1,
                longest: Some(LONGEST_LINE_BREAK),
            },
            ExpressionTree::Concat(items) => {
                items.iter().fold(MatchLengths::NONE, |total, item| {
                    total.then(self.lengths(item))
                })
            }
            ExpressionTree::Alternation(branches) => branches
                .iter()
                .map(|branch| self.lengths(branch))
                .reduce(MatchLengths::or)
                .unwrap_or(MatchLengths::NONE),
            ExpressionTree::Repetition(repetition) => self
                .lengths(&repetition.item)
                .repeated(repetition.min, repetition.max),
            ExpressionTree::Capture { item, .. }
            | ExpressionTree::Written { item, .. }
            | ExpressionTree::Atomic(item) => self.lengths(item),
            ExpressionTree::Backreference { group, .. } | ExpressionTree::Call { group } => {
                self.lengths_of_group(*group)
            }
        }
    }

    fn lengths_of_group(&mut self, group: u32) -> MatchLengths {
        let mut steps = vec![Step::AskFor(group)];
        while let Some(step) = steps.pop() {
            match step {
                Step::Measure(group) => {
                    let lengths = match self.groups.get(&group).copied() {
                        Some(tree) => self.lengths(tree),
                        None => MatchLengths::NONE,
                    };
                    self.lengths_of_groups.insert(group, lengths);
                }
                Step::AskFor(group) => {
                    if let Entry::Vacant(place) = self.lengths_of_groups.entry(group) {
                        place.insert(MatchLengths::UNKNOWN);
                        steps.push(Step::Measure(group));
                        let measured_with = self.measured_with.get(&group);
                        steps.extend(
                            measured_with
                                .into_iter()
                                .flatten()
                                .copied()
                                .map(Step::AskFor),
                        );
                    }
                }
            }
        }
        self.lengths_of_groups
            .get(&group)
            .copied()
            .unwrap_or(MatchLengths::UNKNOWN)
    }
}
