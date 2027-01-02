use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

use crate::regular_expression_items::{
    Branch, Call, Group, GroupKind, Item, Quantified, ReadExpression, Reference, ReferenceTarget,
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
    const LINE_BREAK: Self = Self {
        shortest: 1,
        longest: 2,
    };
}

pub fn check_lookbehinds(read: &ReadExpression<'_>) -> Result<(), MalformedRegularExpression> {
    let mut measurer = Measurer {
        read,
        by_number: None,
        lengths_of_groups: BTreeMap::new(),
        branches_measured: 0,
    };
    measurer.check(&read.branches)
}

struct Measurer<'e, 'p> {
    read: &'e ReadExpression<'p>,
    by_number: Option<BTreeMap<u32, &'e [Branch<'p>]>>,
    lengths_of_groups: BTreeMap<u32, Option<Lengths>>,
    branches_measured: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Within {
    ALookahead,
    ALookbehind,
}

enum Step {
    AskFor(u32),
    Measure(u32),
}

type Measured<T> = Result<T, MalformedRegularExpression>;

impl<'e, 'p> Measurer<'e, 'p> {
    fn check(&mut self, branches: &'e [Branch<'p>]) -> Measured<()> {
        for item in branches.iter().flatten() {
            self.check_item(item)?;
        }
        Ok(())
    }

    fn check_item(&mut self, item: &'e Item<'p>) -> Measured<()> {
        match item {
            Item::Quantified(quantified) => self.check_item(&quantified.item),
            Item::Group(group) => self.check_a_group(group),
            Item::Defined(branches) => self.check(branches),
            Item::Conditional(conditional) => {
                if let Some(look) = conditional.look() {
                    self.check_a_group(look)?;
                }
                self.check(&conditional.branches)
            }
            Item::Byte(_)
            | Item::LineBreak(_)
            | Item::CharacterCluster
            | Item::NeverMatches
            | Item::ZeroWidth(_)
            | Item::Reference(_)
            | Item::Call(_)
            | Item::MatchStart
            | Item::Unsupported => Ok(()),
        }
    }

    fn check_a_group(&mut self, group: &'e Group<'p>) -> Measured<()> {
        match group.kind {
            GroupKind::Lookbehind { .. } => {
                self.measure_the_groups_referred_to(&group.branches)?;
                self.lookbehind(&group.branches)
            }
            GroupKind::Plain
            | GroupKind::ScriptRun
            | GroupKind::Capture(_)
            | GroupKind::Atomic
            | GroupKind::AtomicScriptRun
            | GroupKind::Lookahead { .. } => self.check(&group.branches),
        }
    }

    fn lookbehind(&mut self, branches: &'e [Branch<'p>]) -> Measured<()> {
        let mut longest = 0;
        let mut varies = false;
        for branch in branches {
            let lengths = self.branch(branch)?;
            varies |= lengths.shortest != lengths.longest;
            longest = longest.max(lengths.longest);
        }
        if varies && longest > LONGEST_VARIABLE_LOOKBEHIND {
            return Err(MalformedRegularExpression::LookbehindTooLong);
        }
        Ok(())
    }

    fn group(&mut self, branches: &'e [Branch<'p>]) -> Measured<Lengths> {
        let mut group = Lengths {
            shortest: u32::MAX,
            longest: 0,
        };
        for branch in branches {
            let lengths = self.branch(branch)?;
            group.shortest = group.shortest.min(lengths.shortest);
            group.longest = group.longest.max(lengths.longest);
        }
        Ok(group)
    }

    fn capture(&mut self, number: u32, branches: &'e [Branch<'p>]) -> Measured<Lengths> {
        if self.read.groups_share_numbers {
            return self.group(branches);
        }
        if let Some(known) = self.lengths_of_groups.get(&number).copied().flatten() {
            return Ok(known);
        }
        let lengths = self.group(branches)?;
        self.lengths_of_groups.insert(number, Some(lengths));
        Ok(lengths)
    }

    fn branch(&mut self, branch: &'e Branch<'p>) -> Measured<Lengths> {
        if self.branches_measured > MOST_BRANCHES_MEASURED {
            return Err(MalformedRegularExpression::LookbehindTooLong);
        }
        self.branches_measured = self.branches_measured.saturating_add(1);
        let mut total = Lengths::NONE;
        for item in reachable(branch) {
            let lengths = self.item(item)?;
            total.shortest = total.shortest.saturating_add(lengths.shortest);
            total.longest = total.longest.saturating_add(lengths.longest);
            if total.longest > LONGEST_LOOKBEHIND {
                return Err(MalformedRegularExpression::LookbehindTooLong);
            }
        }
        Ok(total)
    }

    fn item(&mut self, item: &'e Item<'p>) -> Measured<Lengths> {
        match item {
            Item::Byte(_) => Ok(Lengths::ONE_BYTE),
            Item::LineBreak(_) => Ok(Lengths::LINE_BREAK),
            Item::CharacterCluster | Item::Unsupported => {
                Err(MalformedRegularExpression::UnboundedLookbehind)
            }
            Item::ZeroWidth(_) | Item::NeverMatches | Item::Defined(_) | Item::MatchStart => {
                Ok(Lengths::NONE)
            }
            Item::Conditional(conditional) => {
                if let Some(look) = conditional.look() {
                    self.inline_group(look)?;
                }
                self.group(&conditional.branches)
            }
            Item::Reference(reference) => self.lengths_of(self.group_referred_to(reference)?),
            Item::Call(call) => self.lengths_of(self.group_called(call)?),
            Item::Group(group) => self.inline_group(group),
            Item::Quantified(quantified) => self.quantified(quantified),
        }
    }

    fn inline_group(&mut self, group: &'e Group<'p>) -> Measured<Lengths> {
        match group.kind {
            GroupKind::Plain
            | GroupKind::ScriptRun
            | GroupKind::Atomic
            | GroupKind::AtomicScriptRun => self.group(&group.branches),
            GroupKind::Capture(number) => self.capture(number, &group.branches),
            GroupKind::Lookahead { .. } => {
                self.check(&group.branches)?;
                Ok(Lengths::NONE)
            }
            GroupKind::Lookbehind { .. } => {
                self.lookbehind(&group.branches)?;
                Ok(Lengths::NONE)
            }
        }
    }

    fn quantified(&mut self, quantified: &'e Quantified<'p>) -> Measured<Lengths> {
        let lengths = self.item(&quantified.item)?;
        if let Item::Group(group) = &quantified.item
            && matches!(group.kind, GroupKind::Lookahead { .. })
        {
            return Ok(Lengths::NONE);
        }
        let max = quantified
            .max
            .ok_or(MalformedRegularExpression::UnboundedLookbehind)?;
        Ok(Lengths {
            shortest: lengths.shortest.saturating_mul(quantified.min),
            longest: lengths.longest.saturating_mul(max),
        })
    }

    fn lengths_of(&self, group: u32) -> Measured<Lengths> {
        self.lengths_of_groups
            .get(&group)
            .copied()
            .flatten()
            .ok_or(MalformedRegularExpression::UnboundedLookbehind)
    }

    fn group_referred_to(&self, reference: &Reference<'p>) -> Measured<u32> {
        let unbounded = MalformedRegularExpression::UnboundedLookbehind;
        if self.read.groups_share_numbers || reference.within_its_group {
            return Err(unbounded);
        }
        match reference.target {
            ReferenceTarget::Number(number) => Ok(number),
            ReferenceTarget::Name(name) => match self.read.names.groups_named(name) {
                [only] => Ok(*only),
                _ => Err(unbounded),
            },
        }
    }

    fn group_called(&self, call: &Call<'p>) -> Measured<u32> {
        let called = match call.target {
            ReferenceTarget::Number(number) => Some(number),
            ReferenceTarget::Name(name) => self.read.names.groups_named(name).first().copied(),
        };
        called
            .filter(|group| *group > 0 && !call.within_its_group)
            .ok_or(MalformedRegularExpression::UnboundedLookbehind)
    }

    fn measure_the_groups_referred_to(&mut self, branches: &'e [Branch<'p>]) -> Measured<()> {
        let mut steps = Vec::new();
        self.ask_for_the_groups_referred_to(branches, Within::ALookbehind, &mut steps)?;
        while let Some(step) = steps.pop() {
            match step {
                Step::Measure(group) => {
                    let branches = self.branches_of(group)?;
                    let lengths = self.group(branches)?;
                    self.lengths_of_groups.insert(group, Some(lengths));
                }
                Step::AskFor(group) => {
                    if let Entry::Vacant(place) = self.lengths_of_groups.entry(group) {
                        place.insert(None);
                        steps.push(Step::Measure(group));
                        let branches = self.branches_of(group)?;
                        self.ask_for_the_groups_referred_to(
                            branches,
                            Within::ALookbehind,
                            &mut steps,
                        )?;
                    }
                }
            }
        }
        Ok(())
    }

    fn branches_of(&mut self, group: u32) -> Measured<&'e [Branch<'p>]> {
        let read = self.read;
        self.by_number
            .get_or_insert_with(|| {
                let mut found = BTreeMap::new();
                collect_captures(&read.branches, &mut found);
                found
            })
            .get(&group)
            .copied()
            .ok_or(MalformedRegularExpression::ReferenceToNoGroup)
    }

    fn ask_for_the_groups_referred_to(
        &self,
        branches: &[Branch<'p>],
        within: Within,
        steps: &mut Vec<Step>,
    ) -> Measured<()> {
        for item in branches.iter().flat_map(|branch| reachable(branch)) {
            self.ask_for_the_group_an_item_refers_to(item, within, steps)?;
        }
        Ok(())
    }

    fn ask_for_the_groups_a_group_refers_to(
        &self,
        group: &Group<'p>,
        within: Within,
        steps: &mut Vec<Step>,
    ) -> Measured<()> {
        let within = match group.kind {
            GroupKind::Lookahead { .. } => Within::ALookahead,
            GroupKind::Lookbehind { .. } => Within::ALookbehind,
            GroupKind::Plain
            | GroupKind::ScriptRun
            | GroupKind::Atomic
            | GroupKind::AtomicScriptRun
            | GroupKind::Capture(_) => within,
        };
        self.ask_for_the_groups_referred_to(&group.branches, within, steps)
    }

    fn ask_for_the_group_an_item_refers_to(
        &self,
        item: &Item<'p>,
        within: Within,
        steps: &mut Vec<Step>,
    ) -> Measured<()> {
        match item {
            Item::Reference(reference) if within == Within::ALookbehind => {
                steps.push(Step::AskFor(self.group_referred_to(reference)?));
                Ok(())
            }
            Item::Call(call) if within == Within::ALookbehind => {
                steps.push(Step::AskFor(self.group_called(call)?));
                Ok(())
            }
            Item::Quantified(quantified) => {
                self.ask_for_the_group_an_item_refers_to(&quantified.item, within, steps)
            }
            Item::Group(group) => self.ask_for_the_groups_a_group_refers_to(group, within, steps),
            Item::Conditional(conditional) => {
                if let Some(look) = conditional.look() {
                    self.ask_for_the_groups_a_group_refers_to(look, within, steps)?;
                }
                self.ask_for_the_groups_referred_to(&conditional.branches, within, steps)
            }
            Item::Reference(_)
            | Item::Call(_)
            | Item::MatchStart
            | Item::Byte(_)
            | Item::LineBreak(_)
            | Item::CharacterCluster
            | Item::NeverMatches
            | Item::ZeroWidth(_)
            | Item::Defined(_)
            | Item::Unsupported => Ok(()),
        }
    }
}

fn reachable<'e, 'p>(branch: &'e [Item<'p>]) -> impl Iterator<Item = &'e Item<'p>> {
    branch
        .iter()
        .take_while(|item| **item != Item::NeverMatches)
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
        Item::Defined(branches) => collect_captures(branches, found),
        Item::Conditional(conditional) => {
            if let Some(look) = conditional.look() {
                collect_captures(&look.branches, found);
            }
            collect_captures(&conditional.branches, found);
        }
        Item::Byte(_)
        | Item::LineBreak(_)
        | Item::CharacterCluster
        | Item::NeverMatches
        | Item::ZeroWidth(_)
        | Item::Reference(_)
        | Item::Call(_)
        | Item::MatchStart
        | Item::Unsupported => {}
    }
}
