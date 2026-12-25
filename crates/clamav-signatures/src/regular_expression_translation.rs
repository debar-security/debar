use debar_image::{ExpressionTree, LookDirection, TreeRepetition};

use crate::regular_expression_items::{
    Branch, Group, GroupKind, Item, Quantified, ReadExpression, Reference, ReferenceTarget,
};
use crate::regular_expression_zero_width::byte_set;

#[must_use]
pub fn expression_tree(read: &ReadExpression<'_>) -> ExpressionTree {
    Translator { read }.branches(&read.branches)
}

struct Translator<'e, 'p> {
    read: &'e ReadExpression<'p>,
}

impl Translator<'_, '_> {
    fn branches(&self, branches: &[Branch<'_>]) -> ExpressionTree {
        match branches {
            [] => ExpressionTree::Empty,
            [only] => self.branch(only),
            several => ExpressionTree::Alternation(
                several.iter().map(|branch| self.branch(branch)).collect(),
            ),
        }
    }

    fn branch(&self, branch: &[Item<'_>]) -> ExpressionTree {
        match branch {
            [] => ExpressionTree::Concat(Vec::new()),
            [only] => self.item(only),
            several => ExpressionTree::Concat(several.iter().map(|item| self.item(item)).collect()),
        }
    }

    fn item(&self, item: &Item<'_>) -> ExpressionTree {
        match item {
            Item::Byte(bytes) => ExpressionTree::Byte(byte_set(bytes)),
            Item::ZeroWidth(tree) => tree.clone(),
            Item::Reference(reference) => self.reference(reference),
            Item::Group(group) => self.group(group),
            Item::Quantified(quantified) => self.quantified(quantified),
            Item::Unsupported => ExpressionTree::Empty,
        }
    }

    fn reference(&self, reference: &Reference<'_>) -> ExpressionTree {
        let group = match reference.target {
            ReferenceTarget::Number(group) => Some(group),
            ReferenceTarget::Name(name) => self.read.names.groups_named(name).first().copied(),
        };
        group.map_or(ExpressionTree::Empty, |group| {
            ExpressionTree::Backreference {
                group,
                caseless: reference.caseless,
            }
        })
    }

    fn group(&self, group: &Group<'_>) -> ExpressionTree {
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

    fn quantified(&self, quantified: &Quantified<'_>) -> ExpressionTree {
        let Quantified {
            item,
            min,
            max,
            greed,
        } = quantified;
        if *max == Some(0) {
            return ExpressionTree::Empty;
        }
        ExpressionTree::Repetition(Box::new(TreeRepetition {
            min: *min,
            max: *max,
            greed: *greed,
            item: self.item(item),
        }))
    }
}
