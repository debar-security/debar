use debar_image::{
    Assertion, ByteSet, ExpressionTree, LARGEST_BACKTRACKING_PROGRAM, LookDirection, TreeCondition,
    TreeConditional, TreeRepetition,
};

use crate::regular_expression_classes::ByteClass;
use crate::regular_expression_items::{
    Branch, Condition, Conditional, Group, GroupKind, Item, Quantified, ReadExpression, Reference,
    ReferenceTarget,
};
use crate::regular_expression_settings::EmptyMatches;
use crate::regular_expression_syntax::MalformedRegularExpression;
use crate::regular_expression_zero_width::byte_set;

const LINE_END: &[u8] = b"\r\n";

pub fn expression_tree(
    read: &ReadExpression<'_>,
    empty_matches: EmptyMatches,
) -> Result<ExpressionTree, MalformedRegularExpression> {
    let mut translator = Translator {
        read,
        groups_named: 0,
    };
    let tree = translator.branches(&read.branches);
    if translator.groups_named > LARGEST_BACKTRACKING_PROGRAM {
        return Err(MalformedRegularExpression::ReferencesTooManyGroups);
    }
    let refused = match empty_matches {
        EmptyMatches::Allowed => return Ok(tree),
        _ if tree.shortest_match() > 0 => return Ok(tree),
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
            Item::Byte(bytes) => ExpressionTree::Byte(byte_set(bytes)),
            Item::LineBreak(bytes) => line_end_or(bytes),
            Item::CharacterCluster => line_end_or(&ByteClass::default().complement()),
            Item::NeverMatches => ExpressionTree::Byte(ByteSet::of([])),
            Item::ZeroWidth(tree) => tree.clone(),
            Item::Reference(reference) => self.reference(reference),
            Item::Group(group) => self.group(group),
            Item::Quantified(quantified) => self.quantified(quantified),
            Item::Defined(branches) => ExpressionTree::Defined(Box::new(self.branches(branches))),
            Item::Conditional(conditional) => self.conditional(conditional),
            Item::Unsupported => ExpressionTree::Empty,
        }
    }

    fn conditional(&mut self, conditional: &Conditional<'_>) -> ExpressionTree {
        let condition = match conditional.condition {
            Condition::Decided(holds) => TreeCondition::Decided(holds),
            Condition::Captured(_)
            | Condition::CapturedOrInACall { .. }
            | Condition::InACallOf(_)
            | Condition::Look(_) => TreeCondition::Decided(false),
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
            ReferenceTarget::Name(name) => match self.read.names.groups_named(name) {
                [only] => to(*only),
                _ if self.groups_named > LARGEST_BACKTRACKING_PROGRAM => ExpressionTree::Empty,
                shared => {
                    self.groups_named = self.groups_named.saturating_add(shared.len());
                    let mut groups = shared.to_vec();
                    groups.sort_unstable();
                    ExpressionTree::BackreferenceToTheFirstCaptured { groups, folding }
                }
            },
        }
    }

    fn group(&mut self, group: &Group<'_>) -> ExpressionTree {
        let item = match (group.kind, self.branches(&group.branches)) {
            (GroupKind::Lookbehind { .. }, item @ ExpressionTree::Alternation(_))
                if group.branches.len() == 1 =>
            {
                ExpressionTree::Concat(vec![item])
            }
            (_, item) => item,
        };
        let look = |direction, negated, item| ExpressionTree::Lookaround {
            direction,
            negated,
            item: Box::new(item),
        };
        match group.kind {
            GroupKind::Plain => item,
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
            return ExpressionTree::Defined(Box::new(item));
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

fn line_end_or(bytes: &ByteClass) -> ExpressionTree {
    ExpressionTree::Atomic(Box::new(ExpressionTree::Alternation(vec![
        ExpressionTree::literal(LINE_END),
        ExpressionTree::Byte(byte_set(bytes)),
    ])))
}
