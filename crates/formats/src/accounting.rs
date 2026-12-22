use std::collections::VecDeque;

use crate::charged_list::{ChargedItems, ChargedList};
use crate::context::ModuleContext;
use crate::facts::{Fact, Unsupported};
use crate::held_bytes::BoundedMemory;
use crate::limits::Limit;
use crate::module::{ModuleError, ModuleOutput, ObjectWindow, Part, PartSource};

pub trait Container<'o> {
    type Entry;

    fn next_entry(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Visited<'o, Self::Entry>, ModuleError>;

    fn settled(
        &mut self,
        entry: Self::Entry,
        context: &mut ModuleContext,
    ) -> Result<Settled<'o>, ModuleError>;

    fn bytes_in_use(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<ChargedList<ObjectWindow>, ModuleError>;
}

pub enum Visited<'o, E> {
    Entry(E),
    Output(ModuleOutput<'o>),
    Structure(ObjectWindow),
    Ended,
}

#[must_use]
pub struct Settled<'o> {
    outputs: Vec<ModuleOutput<'o>>,
    covered: Covered,
    structure: StructureBeside,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StructureBeside {
    pub before: Option<ObjectWindow>,
    pub after: Option<ObjectWindow>,
}

impl StructureBeside {
    const NONE: Self = Self {
        before: None,
        after: None,
    };
}

pub enum Covered {
    Nothing,
    One(ObjectWindow),
    Each(ChargedItems<ObjectWindow>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HoldsNothing {
    StoresNoBytes,
    SettledBefore,
    NoStepReadsIt,
}

pub struct Named(Option<Fact>);

impl Named {
    pub fn under(limit: Limit, context: &mut ModuleContext) -> Self {
        context.reached_silently(limit);
        Self(None)
    }

    pub fn as_fact(fact: Fact, context: &ModuleContext) -> Self {
        Self((context.records_wanted() || context.facts_wanted()).then_some(fact))
    }

    pub const fn by_the_context(_refused: Limit) -> Self {
        Self(None)
    }
}

impl<'o> Settled<'o> {
    pub fn handed_on(part: Part<'o>, read_from: Covered) -> Self {
        Self {
            outputs: vec![ModuleOutput::Part(part)],
            covered: read_from,
            structure: StructureBeside::NONE,
        }
    }

    pub fn named(Named(fact): Named, left_out: Covered) -> Self {
        Self {
            outputs: fact.map(ModuleOutput::Fact).into_iter().collect(),
            covered: left_out,
            structure: StructureBeside::NONE,
        }
    }

    pub const fn holds_nothing(_because: HoldsNothing) -> Self {
        Self {
            outputs: Vec::new(),
            covered: Covered::Nothing,
            structure: StructureBeside::NONE,
        }
    }

    pub fn against_its_declared_size(
        self,
        declared: u64,
        given: u64,
        context: &ModuleContext,
    ) -> Self {
        if given < declared {
            let fact = Fact::Unsupported(Unsupported::PartShorterThanDeclared);
            self.and_named(Named::as_fact(fact, context))
        } else {
            self
        }
    }

    pub fn beside(self, structure: StructureBeside) -> Self {
        Self { structure, ..self }
    }

    pub fn and_handed_on(mut self, part: Part<'o>) -> Self {
        self.outputs.push(ModuleOutput::Part(part));
        self
    }

    pub fn after(mut self, Named(fact): Named) -> Self {
        if let Some(fact) = fact.filter(|fact| !self.states(*fact)) {
            self.outputs.insert(0, ModuleOutput::Fact(fact));
        }
        self
    }

    pub fn and_named(mut self, Named(fact): Named) -> Self {
        if let Some(fact) = fact.filter(|fact| !self.states(*fact)) {
            self.outputs.push(ModuleOutput::Fact(fact));
        }
        self
    }

    fn states(&self, fact: Fact) -> bool {
        self.outputs
            .iter()
            .any(|output| matches!(output, ModuleOutput::Fact(stated) if *stated == fact))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountedAs {
    HandedOnOrNamed,
    Structure,
}

pub struct Accounted<'o, C: Container<'o>> {
    container: C,
    pending: VecDeque<ModuleOutput<'o>>,
    handed_on_or_named: RunningAccount,
    structure: RunningAccount,
    ended: bool,
}

struct RunningAccount {
    windows: ChargedList<ObjectWindow>,
    kept: Kept,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kept {
    Whole,
    InPart,
}

impl RunningAccount {
    fn within(memory: &BoundedMemory) -> Self {
        Self {
            windows: ChargedList::within(memory),
            kept: Kept::Whole,
        }
    }

    fn add(&mut self, window: ObjectWindow) {
        if let Some(last) = self.windows.last_mut()
            && last.offset.saturating_add(last.length) == window.offset
        {
            last.length = last.length.saturating_add(window.length);
        } else if !self.windows.pushed(window) {
            self.kept = Kept::InPart;
        }
    }
}

impl<'o, C: Container<'o>> Accounted<'o, C> {
    pub fn of(container: C, context: &ModuleContext) -> Self {
        let memory = context.regenerated_reading();
        Self {
            container,
            pending: VecDeque::new(),
            handed_on_or_named: RunningAccount::within(memory),
            structure: RunningAccount::within(memory),
            ended: false,
        }
    }

    fn take_up(&mut self, settled: Settled<'o>) {
        let Settled {
            outputs,
            covered,
            structure,
        } = settled;
        self.pending.extend(outputs);
        match covered {
            Covered::Nothing => {}
            Covered::One(window) => self.handed_on_or_named.add(window),
            Covered::Each(windows) => {
                for window in windows {
                    self.handed_on_or_named.add(window);
                }
            }
        }
        for window in [structure.before, structure.after].into_iter().flatten() {
            self.structure.add(window);
        }
    }

    fn close(&mut self, context: &mut ModuleContext) -> Result<(), ModuleError> {
        self.ended = true;
        let empty = || RunningAccount::within(context.regenerated_reading());
        let handed_on_or_named = std::mem::replace(&mut self.handed_on_or_named, empty());
        let structure = std::mem::replace(&mut self.structure, empty());
        let kept_whole = handed_on_or_named.kept == Kept::Whole && structure.kept == Kept::Whole;
        for (accounted_as, account) in [
            (AccountedAs::HandedOnOrNamed, handed_on_or_named),
            (AccountedAs::Structure, structure),
        ] {
            self.pending.push_back(ModuleOutput::BytesAccountedFor {
                accounted_as,
                windows: account.windows.into_items(),
            });
        }
        if !context.records_wanted() {
            return Ok(());
        }
        if !kept_whole {
            context.reached_silently(Limit::RegeneratedReadingMemory);
            return Ok(());
        }
        let in_use = self.container.bytes_in_use(context)?;
        self.pending
            .push_back(ModuleOutput::BytesInUse(in_use.into_items()));
        Ok(())
    }
}

impl<'o, C: Container<'o>> PartSource<'o> for Accounted<'o, C> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        loop {
            if let Some(output) = self.pending.pop_front() {
                return Ok(Some(output));
            }
            if self.ended {
                return Ok(None);
            }
            match self.container.next_entry(context)? {
                Visited::Entry(entry) => {
                    let settled = self.container.settled(entry, context)?;
                    self.take_up(settled);
                }
                Visited::Output(output) => return Ok(Some(output)),
                Visited::Structure(window) => self.structure.add(window),
                Visited::Ended => self.close(context)?,
            }
        }
    }
}
