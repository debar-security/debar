use std::collections::BTreeMap;

use crate::html::script_tokens::{NameId, ScopeId};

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
    names: BTreeMap<NameId, Option<u32>>,
    parent: Option<ScopeId>,
    pub declaring: Declaring,
    pub after_a_dot: bool,
    pub bracket_depth: u32,
    pub brace_depth: u32,
}

impl Scope {
    fn new(parent: Option<ScopeId>, declaring: Declaring) -> Self {
        Self {
            names: BTreeMap::new(),
            parent,
            declaring,
            after_a_dot: false,
            bracket_depth: 0,
            brace_depth: 0,
        }
    }

    pub const fn outside_brackets_and_braces(&self) -> bool {
        self.bracket_depth == 0 && self.brace_depth == 0
    }
}

pub struct Scopes {
    opened: Vec<Scope>,
    declarations: u32,
    names_listed: usize,
}

impl Scopes {
    pub fn new() -> Self {
        Self {
            opened: vec![Scope::new(None, Declaring::Nothing)],
            declarations: 0,
            names_listed: 0,
        }
    }

    pub fn open_function(&mut self, parent: ScopeId) -> ScopeId {
        let id = ScopeId(u32::try_from(self.opened.len()).unwrap_or(u32::MAX));
        self.opened
            .push(Scope::new(Some(parent), Declaring::FunctionName));
        id
    }

    pub const fn count(&self) -> usize {
        self.opened.len()
    }

    pub const fn names_listed(&self) -> usize {
        self.names_listed
    }

    pub fn scope(&mut self, id: ScopeId) -> Option<&mut Scope> {
        self.opened.get_mut(usize::try_from(id.0).ok()?)
    }

    pub fn parent(&self, id: ScopeId) -> Option<ScopeId> {
        self.opened.get(usize::try_from(id.0).ok()?)?.parent
    }

    pub fn declare(&mut self, id: ScopeId, name: NameId) {
        let number = self.declarations;
        if let Some(scope) = self.scope(id) {
            let listed_now = scope.names.insert(name, Some(number)).is_none();
            self.declarations = self.declarations.saturating_add(1);
            self.names_listed = self.names_listed.saturating_add(usize::from(listed_now));
        }
    }

    pub fn use_name(&mut self, id: ScopeId, name: NameId) {
        if let Some(scope) = self.scope(id) {
            let before = scope.names.len();
            scope.names.entry(name).or_insert(None);
            let listed_now = scope.names.len().saturating_sub(before);
            self.names_listed = self.names_listed.saturating_add(listed_now);
        }
    }

    pub fn numbers_of(
        &self,
        uses: &[(ScopeId, NameId)],
        distinct_names: usize,
    ) -> Vec<Option<u32>> {
        let mut children: Vec<Vec<usize>> = vec![Vec::new(); self.opened.len()];
        for (index, scope) in self.opened.iter().enumerate() {
            if let Some(parent) = scope
                .parent
                .and_then(|parent| usize::try_from(parent.0).ok())
                && let Some(siblings) = children.get_mut(parent)
            {
                siblings.push(index);
            }
        }
        let mut uses_in: Vec<Vec<usize>> = vec![Vec::new(); self.opened.len()];
        for (index, (scope, _)) in uses.iter().enumerate() {
            if let Some(list) = usize::try_from(scope.0)
                .ok()
                .and_then(|scope| uses_in.get_mut(scope))
            {
                list.push(index);
            }
        }
        let mut numbers = vec![None; uses.len()];
        let mut in_view: Vec<Vec<u32>> = vec![Vec::new(); distinct_names];
        let mut walk = vec![(0usize, 0usize)];
        self.enter(0, &mut in_view);
        while let Some((scope, next_child)) = walk.last_mut() {
            if *next_child == 0 {
                for &index in uses_in.get(*scope).map_or(&[][..], Vec::as_slice) {
                    if let (Some(number), Some((_, name))) =
                        (numbers.get_mut(index), uses.get(index))
                    {
                        *number =
                            in_view_of(&in_view, *name).and_then(|numbers| numbers.last().copied());
                    }
                }
            }
            if let Some(&child) = children
                .get(*scope)
                .and_then(|children| children.get(*next_child))
            {
                *next_child = next_child.saturating_add(1);
                self.enter(child, &mut in_view);
                walk.push((child, 0));
            } else {
                let finished = *scope;
                walk.pop();
                self.leave(finished, &mut in_view);
            }
        }
        numbers
    }

    fn enter(&self, scope: usize, in_view: &mut [Vec<u32>]) {
        for (name, number) in self
            .opened
            .get(scope)
            .map(|scope| &scope.names)
            .into_iter()
            .flatten()
        {
            if let (Some(number), Some(numbers)) = (number, in_view_of_mut(in_view, *name)) {
                numbers.push(*number);
            }
        }
    }

    fn leave(&self, scope: usize, in_view: &mut [Vec<u32>]) {
        for (name, number) in self
            .opened
            .get(scope)
            .map(|scope| &scope.names)
            .into_iter()
            .flatten()
        {
            if number.is_some()
                && let Some(numbers) = in_view_of_mut(in_view, *name)
            {
                numbers.pop();
            }
        }
    }
}

fn in_view_of(in_view: &[Vec<u32>], name: NameId) -> Option<&Vec<u32>> {
    in_view.get(usize::try_from(name.0).ok()?)
}

fn in_view_of_mut(in_view: &mut [Vec<u32>], name: NameId) -> Option<&mut Vec<u32>> {
    in_view.get_mut(usize::try_from(name.0).ok()?)
}
