use debar_matching::PageStep;

use crate::html::growing::pushed;
use crate::html::script_memory::widened;
use crate::html::script_numbered_names::NumberedNames;
use crate::html::script_numbers::decimal_digits;
use crate::html::script_tokens::{NameId, ScopeId};
use crate::html::view_work::MostToWrite;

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
    pub parent: u32,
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
pub struct Declaration {
    pub scope: u32,
    pub name: u32,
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

    pub fn instructions_to_place_it(self) -> u64 {
        PageStep::ScopePlaced
            .instructions(self.scopes)
            .saturating_add(PageStep::DeclarationPlaced.instructions(self.declarations))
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
        pushed(
            &mut self.scopes,
            Scope {
                parent: parent.0,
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

    fn most_bytes_of_a_numbered_name(&self) -> usize {
        const LETTER: usize = 1;
        const FEWEST_DIGITS: usize = 3;
        LETTER.saturating_add(decimal_digits(self.declarations.len()).max(FEWEST_DIGITS))
    }

    pub fn most_to_number_a_name(&self) -> MostToWrite {
        MostToWrite {
            instructions_beside_the_bytes: PageStep::NumberSought.instructions(
                NumberedNames::most_steps_to_find_a_number(
                    self.scopes.len(),
                    self.declarations.len(),
                ),
            ),
            bytes: widened(self.most_bytes_of_a_numbered_name()),
        }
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
        NumberedNames::most_held_with_what_it_is_made_of(
            &self.scopes,
            &self.declarations,
            distinct_names,
        )
    }

    pub fn into_parts(self) -> (Vec<Scope>, Vec<Declaration>) {
        (self.scopes, self.declarations)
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

pub fn index_of(id: u32) -> usize {
    usize::try_from(id).unwrap_or(usize::MAX)
}
