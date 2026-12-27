use debar_matching::PageStep;

use crate::html::script_memory::held_by;
use crate::html::script_scopes::{Declaration, GLOBAL, Scope, Scopes, index_of};
use crate::html::script_tokens::{NameId, ScopeId};
use crate::html::view_work::ViewWork;

const PLACES_WHERE_A_DECLARATION_CHANGES_A_NUMBER: usize = 2;

pub struct NumberedNames {
    functions: Vec<Function>,
    ends_by_name: Vec<u32>,
    changes: Vec<Change>,
    current: ScopeId,
    work: ViewWork,
}

#[derive(Debug, Clone, Copy)]
struct Function {
    around_it: u32,
    first_place: u32,
    end: u32,
}

#[derive(Debug, Clone, Copy)]
struct Change {
    from_place: u32,
    declared_as: Option<NumberPlusOne>,
}

type NumberPlusOne = std::num::NonZeroU32;

#[derive(Debug, Clone, Copy)]
struct Numbered {
    function: u32,
    number: NumberPlusOne,
}

impl NumberedNames {
    pub fn of(scopes: Scopes, distinct_names: usize, work: ViewWork) -> Self {
        let (scopes, declarations) = scopes.into_parts();
        work.take(PageStep::ScopePlaced, scopes.len());
        work.take(PageStep::DeclarationPlaced, declarations.len());
        let functions = placed(scopes);
        let (mut by_name, mut ends_by_name) =
            by_name_and_place(&declarations, &functions, distinct_names);
        drop(declarations);
        let mut changes = Vec::with_capacity(
            by_name
                .len()
                .saturating_mul(PLACES_WHERE_A_DECLARATION_CHANGES_A_NUMBER),
        );
        let mut unread = by_name.as_mut_slice();
        let mut read = 0usize;
        for end_of_the_name in &mut ends_by_name {
            let end = index_of(*end_of_the_name);
            let of_the_name = unread
                .split_off_mut(..end.saturating_sub(read))
                .unwrap_or_default();
            changes_of_one_name(of_the_name, &functions, &mut changes);
            *end_of_the_name = u32::try_from(changes.len()).unwrap_or(u32::MAX);
            read = end;
        }
        Self {
            functions,
            ends_by_name,
            changes,
            current: GLOBAL,
            work,
        }
    }

    pub fn most_held_with_what_it_is_made_of(
        scopes: &Vec<Scope>,
        declarations: &Vec<Declaration>,
        distinct_names: usize,
    ) -> u64 {
        let sum = |parts: &[u64]| parts.iter().copied().fold(0, u64::saturating_add);
        let given = held_by::<Declaration>(declarations.capacity());
        let placing = sum(&[
            held_by::<Scope>(scopes.capacity()),
            held_by::<u32>(scopes.len()),
            given,
        ]);
        let ordering = sum(&[
            held_by::<u32>(scopes.len()),
            given,
            held_by::<u32>(declarations.len()),
            held_by::<Numbered>(declarations.len()),
        ]);
        let changing = sum(&[
            held_by::<Numbered>(declarations.len()),
            held_by::<[Change; PLACES_WHERE_A_DECLARATION_CHANGES_A_NUMBER]>(declarations.len()),
        ]);
        sum(&[
            held_by::<Function>(scopes.len()),
            held_by::<u32>(distinct_names),
            placing.max(ordering).max(changing),
        ])
    }

    pub fn most_steps_to_find_a_number(scopes: usize, declarations: usize) -> usize {
        steps_among(
            declarations
                .saturating_mul(PLACES_WHERE_A_DECLARATION_CHANGES_A_NUMBER)
                .min(scopes),
        )
    }

    pub const fn enter_the_function(&mut self, function: ScopeId) {
        self.current = function;
    }

    pub fn leave_the_function(&mut self) {
        if let Some(function) = self.functions.get(index_of(self.current.0)) {
            self.current = ScopeId(function.around_it);
        }
    }

    pub fn number_of(&self, name: NameId) -> Option<u32> {
        let name = index_of(name.0);
        let start = name
            .checked_sub(1)
            .and_then(|before| self.ends_by_name.get(before))
            .map_or(0, |&end| index_of(end));
        let end = index_of(*self.ends_by_name.get(name)?);
        let changes = self.changes.get(start..end)?;
        self.work
            .take(PageStep::NumberSought, steps_among(changes.len()));
        let here = self.functions.get(index_of(self.current.0))?.first_place;
        let after = changes.partition_point(|change| change.from_place <= here);
        let in_view = changes.get(after.checked_sub(1)?)?;
        in_view
            .declared_as
            .map(|number| number.get().saturating_sub(1))
    }
}

fn steps_among(changes: usize) -> usize {
    const STEPS_BESIDE_THE_HALVINGS: usize = 6;
    changes
        .checked_ilog2()
        .map_or(0, |halvings| index_of(halvings).saturating_add(1))
        .saturating_add(STEPS_BESIDE_THE_HALVINGS)
}

fn placed(scopes: Vec<Scope>) -> Vec<Function> {
    let mut functions = Vec::with_capacity(scopes.len());
    functions.extend(scopes.iter().map(|scope| Function {
        around_it: scope.parent,
        first_place: 0,
        end: 1,
    }));
    drop(scopes);
    for at in (1..functions.len()).rev() {
        let Some(&Function { around_it, end, .. }) = functions.get(at) else {
            continue;
        };
        if let Some(around) = functions.get_mut(index_of(around_it)) {
            around.end = around.end.saturating_add(end);
        }
    }
    let mut next_inside = vec![1u32; functions.len()];
    for at in 1..functions.len() {
        let Some(function) = functions.get_mut(at) else {
            continue;
        };
        let Some(next) = next_inside.get_mut(index_of(function.around_it)) else {
            continue;
        };
        function.first_place = *next;
        function.end = next.saturating_add(function.end);
        *next = function.end;
        if let Some(next) = next_inside.get_mut(at) {
            *next = function.first_place.saturating_add(1);
        }
    }
    functions
}

fn by_name_and_place(
    declarations: &[Declaration],
    functions: &[Function],
    distinct_names: usize,
) -> (Vec<Numbered>, Vec<u32>) {
    let declared = |number: u32| declarations.get(index_of(number));
    let every_number = 0..u32::try_from(declarations.len()).unwrap_or(u32::MAX);
    let (by_place, _) = grouped(every_number, functions.len(), 0, |number| {
        let function = functions.get(index_of(declared(number)?.scope))?;
        Some((index_of(function.first_place), number))
    });
    let unread = Numbered {
        function: GLOBAL.0,
        number: NumberPlusOne::MIN,
    };
    grouped(by_place.iter().copied(), distinct_names, unread, |number| {
        let declaration = declared(number)?;
        let numbered = Numbered {
            function: declaration.scope,
            number: NumberPlusOne::MIN.saturating_add(number),
        };
        Some((index_of(declaration.name), numbered))
    })
}

fn grouped<Kept: Copy>(
    numbers: impl ExactSizeIterator<Item = u32> + Clone,
    groups: usize,
    unread: Kept,
    group_of: impl Fn(u32) -> Option<(usize, Kept)>,
) -> (Vec<Kept>, Vec<u32>) {
    let mut ends = vec![0u32; groups];
    for (group, _) in numbers.clone().filter_map(&group_of) {
        if let Some(count) = ends.get_mut(group) {
            *count = count.saturating_add(1);
        }
    }
    let mut before = 0u32;
    for end in &mut ends {
        let count = std::mem::replace(end, before);
        before = before.saturating_add(count);
    }
    let mut in_groups = vec![unread; numbers.len()];
    for (group, kept) in numbers.filter_map(group_of) {
        if let Some(next) = ends.get_mut(group)
            && let Some(place) = in_groups.get_mut(index_of(*next))
        {
            *place = kept;
            *next = next.saturating_add(1);
        }
    }
    (in_groups, ends)
}

fn changes_of_one_name(
    declared: &mut [Numbered],
    functions: &[Function],
    changes: &mut Vec<Change>,
) {
    let whole_script = functions.first().map_or(0, |script| script.end);
    let first = changes.len();
    let mut change = |from_place: u32, declared_as: Option<NumberPlusOne>| {
        let change = Change {
            from_place,
            declared_as,
        };
        match changes.get_mut(first..).and_then(<[Change]>::last_mut) {
            Some(last) if last.from_place == from_place => *last = change,
            _ if from_place < whole_script => changes.push(change),
            _ => {}
        }
    };
    let mut open = 0usize;
    for at in 0..=declared.len() {
        let next = declared.get(at).copied();
        let place = next
            .and_then(|next| functions.get(index_of(next.function)))
            .map_or(whole_script, |function| function.first_place);
        while let Some(innermost) = open.checked_sub(1)
            && let Some(end) = declared
                .get(innermost)
                .and_then(|innermost| functions.get(index_of(innermost.function)))
                .map(|function| function.end)
                .filter(|&end| end <= place)
        {
            open = innermost;
            let around_it = open.checked_sub(1).and_then(|around| declared.get(around));
            change(end, around_it.map(|around| around.number));
        }
        let Some(next) = next else {
            break;
        };
        change(place, Some(next.number));
        let declared_before = open
            .checked_sub(1)
            .and_then(|innermost| declared.get_mut(innermost))
            .filter(|innermost| innermost.function == next.function);
        if let Some(innermost) = declared_before {
            *innermost = next;
        } else if let Some(slot) = declared.get_mut(open) {
            *slot = next;
            open = open.saturating_add(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use debar_matching::WorkMeter;

    use super::*;

    const NAMES: u32 = 4;

    struct Random(u64);

    impl Random {
        fn below(&mut self, bound: u32) -> u32 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            u32::try_from(self.0 >> 40)
                .unwrap()
                .checked_rem(bound)
                .unwrap()
        }
    }

    fn found_by_walking_out(
        numbers: &BTreeMap<(u32, u32), u32>,
        parents: &[ScopeId],
        mut scope: ScopeId,
        name: u32,
    ) -> Option<u32> {
        loop {
            if let Some(&number) = numbers.get(&(scope.0, name)) {
                return Some(number);
            }
            scope = *parents.get(index_of(scope.0).checked_sub(1)?)?;
        }
    }

    #[test]
    fn a_name_has_the_number_declared_last_in_the_nearest_function_around_it() {
        const TREES: u32 = 3_000;
        let mut random = Random(0x9e37_79b9_7f4a_7c15);
        for _ in 0..TREES {
            let mut scopes = Scopes::new();
            let mut numbers = BTreeMap::new();
            let mut parents = Vec::new();
            let functions = random.below(12);
            let mut declared = 0u32;
            for opened in 0..=functions {
                for _ in 0..random.below(4) {
                    let scope = random.below(opened + 1);
                    let name = random.below(NAMES);
                    scopes.declare(ScopeId(scope), NameId(name));
                    numbers.insert((scope, name), declared);
                    declared += 1;
                }
                if opened < functions {
                    let parent = ScopeId(random.below(opened + 1));
                    scopes.open_function(parent);
                    parents.push(parent);
                }
            }
            let names = usize::try_from(NAMES).unwrap();
            let work = ViewWork::charged_to(WorkMeter::unlimited());
            let mut numbered = NumberedNames::of(scopes, names, work);
            for _ in 0..40 {
                let scope = ScopeId(random.below(functions + 1));
                let name = random.below(NAMES);
                numbered.enter_the_function(scope);

                assert_eq!(
                    numbered.number_of(NameId(name)),
                    found_by_walking_out(&numbers, &parents, scope, name)
                );
            }
        }
    }

    #[test]
    fn as_many_numbers_are_found_for_the_same_work_whichever_functions_they_lie_in() {
        const DECLARED: u32 = 50_000;
        const TURNS: u32 = 30_000;
        let work_for = |other_function: ScopeId| {
            let work = WorkMeter::unlimited();
            let mut scopes = Scopes::new();
            let wide = scopes.open_function(GLOBAL);
            for name in 0..DECLARED {
                scopes.declare(wide, NameId(name));
            }
            scopes.open_function(GLOBAL);
            let charged = ViewWork::charged_to(work.clone());
            let names = usize::try_from(DECLARED).unwrap();
            let mut numbered = NumberedNames::of(scopes, names, charged.clone());
            for turn in 0..TURNS {
                numbered.enter_the_function(if turn % 2 == 0 { wide } else { other_function });
                numbered.number_of(NameId(turn));
            }
            charged.paid().unwrap();
            work.spent()
        };

        assert_eq!(work_for(ScopeId(2)), work_for(ScopeId(1)));
    }
}
