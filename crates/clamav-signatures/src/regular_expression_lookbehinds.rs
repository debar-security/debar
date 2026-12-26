use std::collections::BTreeMap;

use crate::regular_expression_items::{
    Branch, Group, GroupKind, Item, Quantified, ReadExpression, Reference, ReferenceTarget,
};
use crate::regular_expression_syntax::MalformedRegularExpression;

const LONGEST_LOOKBEHIND: u32 = 65_535;
pub const LONGEST_VARIABLE_LOOKBEHIND: u32 = 255;
const MOST_BRANCHES_MEASURED: usize = 2_000;

#[derive(Clone, Copy, Default)]
struct Lengths {
    shortest: u32,
    longest: u32,
}

impl Lengths {
    const NONE: Self = Self {
        shortest: 0,
        longest: 0,
    };
    const ONE_BYTE: Self = Self {
        shortest: 1,
        longest: 1,
    };
}

pub fn check_lookbehinds(read: &ReadExpression<'_>) -> Result<(), MalformedRegularExpression> {
    let mut measurer = Measurer {
        read,
        by_number: None,
        known: BTreeMap::new(),
        branches_measured: 0,
    };
    measurer.check(&read.branches, &[])
}

struct Measurer<'e, 'p> {
    read: &'e ReadExpression<'p>,
    by_number: Option<BTreeMap<u32, &'e [Branch<'p>]>>,
    known: BTreeMap<u32, Lengths>,
    branches_measured: usize,
}

type Measured<T> = Result<T, MalformedRegularExpression>;

impl<'e, 'p> Measurer<'e, 'p> {
    fn check(&mut self, branches: &'e [Branch<'p>], referred: &[u32]) -> Measured<()> {
        for item in branches.iter().flatten() {
            self.check_item(item, referred)?;
        }
        Ok(())
    }

    fn check_item(&mut self, item: &'e Item<'p>, referred: &[u32]) -> Measured<()> {
        match item {
            Item::Quantified(quantified) => self.check_item(&quantified.item, referred),
            Item::Group(group) => match group.kind {
                GroupKind::Lookbehind { .. } => self.lookbehind(&group.branches, referred),
                GroupKind::Plain
                | GroupKind::Capture(_)
                | GroupKind::Atomic
                | GroupKind::Lookahead { .. } => self.check(&group.branches, referred),
            },
            Item::Byte(_) | Item::ZeroWidth(_) | Item::Reference(_) | Item::Unsupported => Ok(()),
        }
    }

    fn lookbehind(&mut self, branches: &'e [Branch<'p>], referred: &[u32]) -> Measured<()> {
        let mut longest = 0;
        let mut varies = false;
        for branch in branches {
            let lengths = self.branch(branch, referred)?;
            varies |= lengths.shortest != lengths.longest;
            longest = longest.max(lengths.longest);
        }
        if varies && longest > LONGEST_VARIABLE_LOOKBEHIND {
            return Err(MalformedRegularExpression::LookbehindTooLong);
        }
        Ok(())
    }

    fn group(&mut self, branches: &'e [Branch<'p>], referred: &[u32]) -> Measured<Lengths> {
        let mut group = Lengths {
            shortest: u32::MAX,
            longest: 0,
        };
        for branch in branches {
            let lengths = self.branch(branch, referred)?;
            group.shortest = group.shortest.min(lengths.shortest);
            group.longest = group.longest.max(lengths.longest);
        }
        Ok(group)
    }

    fn capture(
        &mut self,
        number: u32,
        branches: &'e [Branch<'p>],
        referred: &[u32],
    ) -> Measured<Lengths> {
        if self.read.groups_share_numbers {
            return self.group(branches, referred);
        }
        if let Some(known) = self.known.get(&number) {
            return Ok(*known);
        }
        let lengths = self.group(branches, referred)?;
        self.known.insert(number, lengths);
        Ok(lengths)
    }

    fn branch(&mut self, branch: &'e Branch<'p>, referred: &[u32]) -> Measured<Lengths> {
        if self.branches_measured > MOST_BRANCHES_MEASURED {
            return Err(MalformedRegularExpression::LookbehindTooLong);
        }
        self.branches_measured = self.branches_measured.saturating_add(1);
        let mut total = Lengths::NONE;
        for item in branch {
            let lengths = self.item(item, referred)?;
            total.shortest = total.shortest.saturating_add(lengths.shortest);
            total.longest = total.longest.saturating_add(lengths.longest);
            if total.longest > LONGEST_LOOKBEHIND {
                return Err(MalformedRegularExpression::LookbehindTooLong);
            }
        }
        Ok(total)
    }

    fn item(&mut self, item: &'e Item<'p>, referred: &[u32]) -> Measured<Lengths> {
        match item {
            Item::Byte(_) => Ok(Lengths::ONE_BYTE),
            Item::ZeroWidth(_) | Item::Unsupported => Ok(Lengths::NONE),
            Item::Reference(reference) => self.reference(reference, referred),
            Item::Group(group) => self.inline_group(group, referred),
            Item::Quantified(quantified) => self.quantified(quantified, referred),
        }
    }

    fn inline_group(&mut self, group: &'e Group<'p>, referred: &[u32]) -> Measured<Lengths> {
        match group.kind {
            GroupKind::Plain | GroupKind::Atomic => self.group(&group.branches, referred),
            GroupKind::Capture(number) => self.capture(number, &group.branches, referred),
            GroupKind::Lookahead { .. } => {
                self.check(&group.branches, referred)?;
                Ok(Lengths::NONE)
            }
            GroupKind::Lookbehind { .. } => {
                self.lookbehind(&group.branches, referred)?;
                Ok(Lengths::NONE)
            }
        }
    }

    fn quantified(
        &mut self,
        quantified: &'e Quantified<'p>,
        referred: &[u32],
    ) -> Measured<Lengths> {
        let lengths = self.item(&quantified.item, referred)?;
        let max = quantified
            .max
            .ok_or(MalformedRegularExpression::UnboundedLookbehind)?;
        Ok(Lengths {
            shortest: lengths.shortest.saturating_mul(quantified.min),
            longest: lengths.longest.saturating_mul(max),
        })
    }

    fn reference(&mut self, reference: &Reference<'p>, referred: &[u32]) -> Measured<Lengths> {
        let unbounded = MalformedRegularExpression::UnboundedLookbehind;
        if self.read.groups_share_numbers || reference.within_its_group {
            return Err(unbounded);
        }
        let number = match reference.target {
            ReferenceTarget::Number(number) => number,
            ReferenceTarget::Name(name) => match self.read.names.groups_named(name) {
                [only] => *only,
                _ => return Err(unbounded),
            },
        };
        if referred.contains(&number) {
            return Err(unbounded);
        }
        let read = self.read;
        let branches = *self
            .by_number
            .get_or_insert_with(|| {
                let mut found = BTreeMap::new();
                collect_captures(&read.branches, &mut found);
                found
            })
            .get(&number)
            .ok_or(MalformedRegularExpression::ReferenceToNoGroup)?;
        let mut within = referred.to_vec();
        within.push(number);
        self.capture(number, branches, &within)
    }
}

fn collect_captures<'e, 'p>(
    branches: &'e [Branch<'p>],
    found: &mut BTreeMap<u32, &'e [Branch<'p>]>,
) {
    for item in branches.iter().flatten() {
        collect_captures_of(item, found);
    }
}

fn collect_captures_of<'e, 'p>(item: &'e Item<'p>, found: &mut BTreeMap<u32, &'e [Branch<'p>]>) {
    match item {
        Item::Quantified(quantified) => collect_captures_of(&quantified.item, found),
        Item::Group(group) => {
            if let GroupKind::Capture(number) = group.kind {
                found.entry(number).or_insert(&group.branches);
            }
            collect_captures(&group.branches, found);
        }
        Item::Byte(_) | Item::ZeroWidth(_) | Item::Reference(_) | Item::Unsupported => {}
    }
}
