use debar_image::{
    Assertion, ByteSet, ExpressionTree, LARGEST_BACKTRACKING_PROGRAM, LookDirection, Shorthand,
    TreeCondition, TreeConditional, TreeRepetition, WrittenForm,
};

use crate::regular_expression_classes::ByteClass;
use crate::regular_expression_items::{
    Branch, Call, Condition, Conditional, Group, GroupKind, Item, Quantified, ReadExpression,
    Reference, ReferenceTarget,
};
use crate::regular_expression_settings::{EmptyMatches, Settings};
use crate::regular_expression_syntax::MalformedRegularExpression;
use crate::regular_expression_zero_width::byte_set;

const LINE_BREAK: WrittenForm = WrittenForm::Shorthand(Shorthand::LineBreak);
const CHARACTER_CLUSTER: WrittenForm = WrittenForm::Shorthand(Shorthand::CharacterCluster);
const THE_WHOLE: u32 = 0;

pub fn expression_tree(
    read: &ReadExpression<'_>,
    settings: &Settings,
) -> Result<ExpressionTree, MalformedRegularExpression> {
    let tree = tree_of_what_was_read(read, settings.empty_matches)?;
    Ok(if settings.runs_give_back {
        tree.written_as(WrittenForm::RunsThatGiveBack)
    } else {
        tree
    })
}

fn tree_of_what_was_read(
    read: &ReadExpression<'_>,
    empty_matches: EmptyMatches,
) -> Result<ExpressionTree, MalformedRegularExpression> {
    let mut translator = Translator {
        read,
        groups_named: 0,
        calls_the_whole: false,
        moves_the_start: false,
    };
    let tree = translator.branches(&read.branches);
    let tree = if translator.calls_the_whole {
        ExpressionTree::Capture {
            group: THE_WHOLE,
            item: Box::new(tree),
        }
    } else {
        tree
    };
    if translator.groups_named > LARGEST_BACKTRACKING_PROGRAM {
        return Err(MalformedRegularExpression::ReferencesTooManyGroups);
    }
    let refused = match empty_matches {
        EmptyMatches::Allowed => return Ok(tree),
        _ if tree.shortest_match() > 0 && !translator.moves_the_start => return Ok(tree),
        EmptyMatches::RefusedWhereTheSearchStarts => Assertion::NotWhereTheSearchStarted,
        EmptyMatches::Refused => Assertion::NotWhereTheMatchStarted,
    };
    Ok(ExpressionTree::Concat(vec![
        tree,
        ExpressionTree::Assertion(refused),
    ]))
}

struct Translator<'e, 'p> {
    read: &'e ReadExpression<'p>,
    groups_named: usize,
    calls_the_whole: bool,
    moves_the_start: bool,
}

impl Translator<'_, '_> {
    fn branches(&mut self, branches: &[Branch<'_>]) -> ExpressionTree {
        match branches {
            [] => ExpressionTree::Empty,
            [only] => self.branch(only),
            several => ExpressionTree::Alternation(
                several.iter().map(|branch| self.branch(branch)).collect(),
            ),
        }
    }

    fn branch(&mut self, branch: &[Item<'_>]) -> ExpressionTree {
        let reachable = branch
            .iter()
            .position(|item| *item == Item::NeverMatches)
            .map_or(branch.len(), |fails| fails.saturating_add(1));
        match branch.split_at_checked(reachable) {
            None | Some((_, [])) => self.items(branch),
            Some((reached, never_reached)) => ExpressionTree::Concat(vec![
                self.items(reached),
                ExpressionTree::Defined(Box::new(self.items(never_reached))),
            ]),
        }
    }

    fn items(&mut self, items: &[Item<'_>]) -> ExpressionTree {
        match items {
            [] => ExpressionTree::Concat(Vec::new()),
            [only] => self.item(only),
            several => ExpressionTree::Concat(several.iter().map(|item| self.item(item)).collect()),
        }
    }

    fn item(&mut self, item: &Item<'_>) -> ExpressionTree {
        match item {
            Item::Byte(bytes) => bytes.tree(),
            Item::LineBreak(bytes) => {
                ExpressionTree::LineBreakOr(byte_set(bytes)).written_as(LINE_BREAK)
            }
            Item::CharacterCluster => {
                ExpressionTree::LineBreakOr(byte_set(&ByteClass::default().complement()))
                    .written_as(CHARACTER_CLUSTER)
            }
            Item::NeverMatches => {
                ExpressionTree::Byte(ByteSet::of([])).written_as(WrittenForm::Verb)
            }
            Item::ZeroWidth(tree) => tree.clone(),
            Item::Reference(reference) => self.reference(reference),
            Item::Call(call) => self.call(call),
            Item::MatchStart => {
                self.moves_the_start = true;
                ExpressionTree::MatchStart
            }
            Item::Group(group) => self.group(group),
            Item::Quantified(quantified) => self.quantified(quantified),
            Item::Defined(branches) => ExpressionTree::Defined(Box::new(self.branches(branches))),
            Item::Conditional(conditional) => self.conditional(conditional),
            Item::Unsupported => ExpressionTree::Empty,
        }
    }

    fn conditional(&mut self, conditional: &Conditional<'_>) -> ExpressionTree {
        let condition = match &conditional.condition {
            Condition::Decided(holds) => TreeCondition::Decided(*holds),
            Condition::Captured(ReferenceTarget::Number(group)) => {
                TreeCondition::Captured(vec![*group])
            }
            Condition::Captured(ReferenceTarget::Name(name)) => {
                TreeCondition::Captured(self.groups_named(name))
            }
            Condition::CapturedOrInACall { name, group } => match self.groups_named(name) {
                named if !named.is_empty() => TreeCondition::Captured(named),
                _ => match group {
                    Some(group) => TreeCondition::InACallOf(vec![*group]),
                    None => TreeCondition::InACall,
                },
            },
            Condition::InACallOf(name) => TreeCondition::InACallOf(self.groups_named(name)),
            Condition::Look(look) => match self.group(look) {
                ExpressionTree::Lookaround {
                    direction,
                    negated,
                    item,
                } => TreeCondition::Look {
                    direction,
                    negated,
                    item,
                },
                _ => TreeCondition::Decided(false),
            },
        };
        let mut branches = conditional
            .branches
            .iter()
            .map(|branch| self.branch(branch));
        let yes = branches.next().unwrap_or(ExpressionTree::Empty);
        let no = branches.next();
        ExpressionTree::Conditional(Box::new(TreeConditional { condition, yes, no }))
    }

    fn reference(&mut self, reference: &Reference<'_>) -> ExpressionTree {
        let folding = reference.folding;
        let to = |group| ExpressionTree::Backreference { group, folding };
        match reference.target {
            ReferenceTarget::Number(group) => to(group),
            ReferenceTarget::Name(name) => match self.groups_named(name) {
                groups if groups.len() == 1 => groups
                    .first()
                    .map_or(ExpressionTree::Empty, |only| to(*only)),
                groups => ExpressionTree::BackreferenceToTheFirstCaptured { groups, folding },
            },
        }
    }

    fn groups_named(&mut self, name: &[u8]) -> Vec<u32> {
        let named = self.read.names.groups_named(name);
        self.groups_named = self
            .groups_named
            .saturating_add(named.len().saturating_sub(1));
        if self.groups_named > LARGEST_BACKTRACKING_PROGRAM {
            return Vec::new();
        }
        let mut groups = named.to_vec();
        groups.sort_unstable();
        groups
    }

    fn call(&mut self, call: &Call<'_>) -> ExpressionTree {
        let group = match call.target {
            ReferenceTarget::Number(group) => group,
            ReferenceTarget::Name(name) => {
                let named = self.read.names.groups_named(name);
                named.first().copied().unwrap_or(THE_WHOLE)
            }
        };
        self.calls_the_whole |= group == THE_WHOLE;
        ExpressionTree::Call { group }
    }

    fn group(&mut self, group: &Group<'_>) -> ExpressionTree {
        let item = self.branches(&group.branches);
        let look = |direction, negated, item| ExpressionTree::Lookaround {
            direction,
            negated,
            item: Box::new(item),
        };
        match group.kind {
            GroupKind::Plain => item.written_as(WrittenForm::PlainGroup),
            GroupKind::ScriptRun => item.written_as(WrittenForm::ScriptRun),
            GroupKind::AtomicScriptRun => {
                ExpressionTree::Atomic(Box::new(item.written_as(WrittenForm::ScriptRun)))
            }
            GroupKind::Capture(group) => ExpressionTree::Capture {
                group,
                item: Box::new(item),
            },
            GroupKind::Atomic => ExpressionTree::Atomic(Box::new(item)),
            GroupKind::Lookahead { negated } => look(LookDirection::Ahead, negated, item),
            GroupKind::Lookbehind { negated } => look(LookDirection::Behind, negated, item),
        }
    }

    fn quantified(&mut self, quantified: &Quantified<'_>) -> ExpressionTree {
        let Quantified {
            item,
            min,
            max,
            greed,
        } = quantified;
        let item = self.item(item);
        if *max == Some(0) {
            return match quantified.item {
                Item::Byte(_) | Item::LineBreak(_) | Item::CharacterCluster => {
                    ExpressionTree::Concat(Vec::new())
                }
                _ => ExpressionTree::Defined(Box::new(item)),
            };
        }
        let max = match (&item, max) {
            (ExpressionTree::Lookaround { .. }, None) => Some(min.saturating_add(1)),
            _ => *max,
        };
        ExpressionTree::Repetition(Box::new(TreeRepetition {
            min: *min,
            max,
            greed: *greed,
            item,
        }))
    }
}
