use std::collections::BTreeMap;

use debar_image::{CaseFolding, ExpressionTree, Greed};

use crate::regular_expression_classes::ByteClass;
use crate::regular_expression_written_bytes::WrittenBytes;

pub type Branch<'p> = Vec<Item<'p>>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item<'p> {
    Byte(WrittenBytes),
    LineBreak(ByteClass),
    CharacterCluster,
    NeverMatches,
    ZeroWidth(ExpressionTree),
    Reference(Reference<'p>),
    Call(Call<'p>),
    MatchStart,
    Group(Group<'p>),
    Quantified(Box<Quantified<'p>>),
    Defined(Vec<Branch<'p>>),
    Conditional(Box<Conditional<'p>>),
    Unsupported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReferenceTarget<'p> {
    Number(u32),
    Name(&'p [u8]),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reference<'p> {
    pub target: ReferenceTarget<'p>,
    pub folding: CaseFolding,
    pub within_its_group: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Call<'p> {
    pub target: ReferenceTarget<'p>,
    pub within_its_group: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupKind {
    Plain,
    ScriptRun,
    Capture(u32),
    Atomic,
    AtomicScriptRun,
    Lookahead { negated: bool },
    Lookbehind { negated: bool },
}

impl GroupKind {
    #[must_use]
    pub const fn is_a_lookaround(self) -> bool {
        match self {
            Self::Lookahead { .. } | Self::Lookbehind { .. } => true,
            Self::Plain
            | Self::ScriptRun
            | Self::Capture(_)
            | Self::Atomic
            | Self::AtomicScriptRun => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group<'p> {
    pub kind: GroupKind,
    pub branches: Vec<Branch<'p>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conditional<'p> {
    pub condition: Condition<'p>,
    pub branches: Vec<Branch<'p>>,
}

impl<'p> Conditional<'p> {
    #[must_use]
    pub const fn look(&self) -> Option<&Group<'p>> {
        match &self.condition {
            Condition::Look(group) => Some(group),
            Condition::Decided(_)
            | Condition::Captured(_)
            | Condition::CapturedOrInACall { .. }
            | Condition::InACallOf(_) => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Condition<'p> {
    Decided(bool),
    Captured(ReferenceTarget<'p>),
    CapturedOrInACall { name: &'p [u8], group: Option<u32> },
    InACallOf(&'p [u8]),
    Look(Group<'p>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Quantified<'p> {
    pub item: Item<'p>,
    pub min: u32,
    pub max: Option<u32>,
    pub greed: Greed,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupNames<'p> {
    groups_of_names: BTreeMap<&'p [u8], Vec<u32>>,
    names_of_groups: BTreeMap<u32, &'p [u8]>,
}

impl<'p> GroupNames<'p> {
    pub fn give(&mut self, group: u32, name: &'p [u8]) {
        self.names_of_groups.insert(group, name);
        self.groups_of_names.entry(name).or_default().push(group);
    }

    #[must_use]
    pub fn count(&self) -> usize {
        self.names_of_groups.len()
    }

    #[must_use]
    pub fn name_of(&self, group: u32) -> Option<&'p [u8]> {
        self.names_of_groups.get(&group).copied()
    }

    #[must_use]
    pub fn groups_named(&self, name: &[u8]) -> &[u32] {
        self.groups_of_names.get(name).map_or(&[], Vec::as_slice)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadExpression<'p> {
    pub branches: Vec<Branch<'p>>,
    pub groups: u32,
    pub names: GroupNames<'p>,
    pub groups_share_numbers: bool,
}
