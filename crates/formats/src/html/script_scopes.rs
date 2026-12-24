use debar_matching::PageStep;

use crate::html::growing::pushed;
use crate::html::script_memory::held_by;
use crate::html::script_numbers::decimal_digits;
use crate::html::script_tokens::{NameId, ScopeId};
use crate::html::view_work::ViewWork;

pub const GLOBAL: ScopeId = ScopeId(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Declaring {
    Nothing,
    VariableName,
    VariableInitialiser,
    FunctionName,
    ParameterListNext,
    Parameters,
}

pub struct Scope {
    parent: u32,
    depth: u32,
    pub declaring: Declaring,
    pub after_a_dot: bool,
    pub bracket_depth: u32,
    pub brace_depth: u32,
}

impl Scope {
    pub const fn outside_brackets_and_braces(&self) -> bool {
        self.bracket_depth == 0 && self.brace_depth == 0
    }
}

#[derive(Debug, Clone, Copy)]
struct Declaration {
    scope: u32,
    name: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct DeclaredSoFar {
    scopes: usize,
    declarations: usize,
}

impl DeclaredSoFar {
    pub const fn since(self, then: Self) -> Self {
        Self {
            scopes: self.scopes.saturating_sub(then.scopes),
            declarations: self.declarations.saturating_sub(then.declarations),
        }
    }

    pub fn instructions_to_come_into_view_and_leave_it(self) -> u64 {
        const IN_AND_OUT: usize = 2;
        PageStep::ScopeCrossed
            .instructions(self.scopes.saturating_mul(IN_AND_OUT))
            .saturating_add(
                PageStep::DeclarationExchanged
                    .instructions(self.declarations.saturating_mul(IN_AND_OUT)),
            )
    }
}

pub struct Scopes {
    scopes: Vec<Scope>,
    declarations: Vec<Declaration>,
}

impl Scopes {
    pub fn new() -> Self {
        Self {
            scopes: vec![Scope {
                parent: GLOBAL.0,
                depth: 0,
                declaring: Declaring::Nothing,
                after_a_dot: false,
                bracket_depth: 0,
                brace_depth: 0,
            }],
            declarations: Vec::new(),
        }
    }

    pub fn open_function(&mut self, parent: ScopeId) -> ScopeId {
        let id = ScopeId(u32::try_from(self.scopes.len()).unwrap_or(u32::MAX));
        let depth = self.depth(parent).saturating_add(1);
        pushed(
            &mut self.scopes,
            Scope {
                parent: parent.0,
                depth,
                declaring: Declaring::FunctionName,
                after_a_dot: false,
                bracket_depth: 0,
                brace_depth: 0,
            },
        );
        id
    }

    pub fn scope(&mut self, id: ScopeId) -> Option<&mut Scope> {
        self.scopes.get_mut(index_of(id.0))
    }

    pub const fn declared_so_far(&self) -> DeclaredSoFar {
        DeclaredSoFar {
            scopes: self.scopes.len(),
            declarations: self.declarations.len(),
        }
    }

    pub fn forget_what_was_declared_since(&mut self, then: DeclaredSoFar) {
        self.scopes.truncate(then.scopes);
        self.declarations.truncate(then.declarations);
    }

    pub fn most_bytes_of_a_numbered_name(&self) -> usize {
        const LETTER: usize = 1;
        const FEWEST_DIGITS: usize = 3;
        LETTER.saturating_add(decimal_digits(self.declarations.len()).max(FEWEST_DIGITS))
    }

    pub fn parent(&self, id: ScopeId) -> Option<ScopeId> {
        parent_in(&self.scopes, id)
    }

    pub fn declare(&mut self, id: ScopeId, name: NameId) {
        if self.scopes.get(index_of(id.0)).is_some() {
            pushed(
                &mut self.declarations,
                Declaration {
                    scope: id.0,
                    name: name.0,
                },
            );
        }
    }

    pub fn most_held_to_number(&self, distinct_names: usize) -> u64 {
        let scopes_to_walk = self.scopes.len().saturating_add(2);
        [
            held_by::<Scope>(self.scopes.capacity()),
            held_by::<Declaration>(self.declarations.capacity()),
            held_by::<Declared>(self.declarations.len()),
            held_by::<[u32; 3]>(scopes_to_walk),
            held_by::<u32>(distinct_names),
        ]
        .into_iter()
        .fold(0, u64::saturating_add)
    }

    pub fn into_names_in_view(self, distinct_names: usize, work: ViewWork) -> NamesInView {
        let mut first_in_scope = vec![0u32; self.scopes.len().saturating_add(1)];
        for declaration in &self.declarations {
            if let Some(count) =
                first_in_scope.get_mut(index_of(declaration.scope).saturating_add(1))
            {
                *count = count.saturating_add(1);
            }
        }
        let mut before = 0u32;
        for first in &mut first_in_scope {
            before = before.saturating_add(*first);
            *first = before;
        }
        let mut by_scope = vec![Declared::default(); self.declarations.len()];
        for (number, declaration) in self.declarations.iter().enumerate().rev() {
            let Some(after) = first_in_scope.get_mut(index_of(declaration.scope).saturating_add(1))
            else {
                continue;
            };
            *after = after.saturating_sub(1);
            if let Some(place) = by_scope.get_mut(index_of(*after)) {
                *place = Declared {
                    name: declaration.name,
                    number_or_the_one_it_hides: u32::try_from(number)
                        .unwrap_or(u32::MAX)
                        .saturating_add(1),
                };
            }
        }
        let mut names = NamesInView {
            scopes: self.scopes,
            first_in_scope,
            by_scope,
            numbers_in_view: vec![0u32; distinct_names],
            current: GLOBAL,
            work,
        };
        names.enter(GLOBAL);
        names
    }

    fn depth(&self, id: ScopeId) -> u32 {
        depth_in(&self.scopes, id)
    }
}

fn parent_in(scopes: &[Scope], id: ScopeId) -> Option<ScopeId> {
    if id == GLOBAL {
        return None;
    }
    scopes
        .get(index_of(id.0))
        .map(|scope| ScopeId(scope.parent))
}

fn depth_in(scopes: &[Scope], id: ScopeId) -> u32 {
    scopes.get(index_of(id.0)).map_or(0, |scope| scope.depth)
}

#[derive(Debug, Clone, Copy, Default)]
struct Declared {
    name: u32,
    number_or_the_one_it_hides: u32,
}

pub struct NamesInView {
    scopes: Vec<Scope>,
    first_in_scope: Vec<u32>,
    by_scope: Vec<Declared>,
    numbers_in_view: Vec<u32>,
    current: ScopeId,
    work: ViewWork,
}

impl NamesInView {
    pub fn number_of(&self, name: NameId) -> Option<u32> {
        self.numbers_in_view
            .get(index_of(name.0))
            .and_then(|number| number.checked_sub(1))
    }

    pub fn leave_the_function(&mut self) {
        if let Some(parent) = parent_in(&self.scopes, self.current) {
            self.leave(self.current);
            self.current = parent;
        }
    }

    pub fn move_to(&mut self, target: ScopeId) {
        let mut entered = Vec::new();
        let mut above = target;
        while depth_in(&self.scopes, above) > depth_in(&self.scopes, self.current) {
            entered.push(above);
            above = self.parent_or_global(above);
        }
        while depth_in(&self.scopes, self.current) > depth_in(&self.scopes, above) {
            self.leave_the_function();
        }
        while self.current != above {
            entered.push(above);
            above = self.parent_or_global(above);
            self.leave_the_function();
        }
        for scope in entered.into_iter().rev() {
            self.enter(scope);
            self.current = scope;
        }
    }

    fn parent_or_global(&self, scope: ScopeId) -> ScopeId {
        parent_in(&self.scopes, scope).unwrap_or(GLOBAL)
    }

    fn declared_in(&self, scope: ScopeId) -> std::ops::Range<usize> {
        let at = index_of(scope.0).saturating_add(1);
        let start = self
            .first_in_scope
            .get(at)
            .map_or(0, |start| index_of(*start));
        let end = self
            .first_in_scope
            .get(at.saturating_add(1))
            .map_or(self.by_scope.len(), |end| index_of(*end));
        start..end
    }

    fn crossed(&self, scope: ScopeId) -> std::ops::Range<usize> {
        let declared = self.declared_in(scope);
        self.work.take(PageStep::ScopeCrossed, 1);
        self.work
            .take(PageStep::DeclarationExchanged, declared.len());
        declared
    }

    fn enter(&mut self, scope: ScopeId) {
        for at in self.crossed(scope) {
            self.exchange_with_the_number_in_view(at);
        }
    }

    fn leave(&mut self, scope: ScopeId) {
        for at in self.crossed(scope).rev() {
            self.exchange_with_the_number_in_view(at);
        }
    }
}

impl NamesInView {
    fn exchange_with_the_number_in_view(&mut self, at: usize) {
        if let Some(declared) = self.by_scope.get_mut(at)
            && let Some(in_view) = self.numbers_in_view.get_mut(index_of(declared.name))
        {
            std::mem::swap(in_view, &mut declared.number_or_the_one_it_hides);
        }
    }
}

fn index_of(id: u32) -> usize {
    usize::try_from(id).unwrap_or(usize::MAX)
}
