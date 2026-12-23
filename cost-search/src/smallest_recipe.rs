use crate::piece_lists::{every_path, joined, list_at};
use crate::recipe::{Piece, Recipe, Times};

const MOST_ROUNDS: usize = 6;

pub fn smallest(recipe: Recipe, mut still_costs: impl FnMut(&Recipe) -> bool) -> Recipe {
    let mut smallest = recipe;
    for _ in 0..MOST_ROUNDS {
        let before = smallest.clone();
        without_parts(&mut smallest, &mut still_costs);
        with_simpler_pieces(&mut smallest, &mut still_costs);
        with_shorter_literals(&mut smallest, &mut still_costs);
        if smallest == before {
            break;
        }
    }
    smallest
}

fn without_parts(smallest: &mut Recipe, still_costs: &mut impl FnMut(&Recipe) -> bool) {
    let mut at = 0usize;
    while at < smallest.parts.len() {
        let mut without = smallest.clone();
        without.parts.remove(at);
        let mut once = smallest.clone();
        let is_repeated = once.parts.get_mut(at).is_some_and(|part| {
            let is_repeated = part.times != Times::Fixed(1);
            part.times = Times::Fixed(1);
            is_repeated
        });
        if !without.parts.is_empty() && still_costs(&without) {
            *smallest = without;
            continue;
        }
        if is_repeated && still_costs(&once) {
            *smallest = once;
        }
        at = at.saturating_add(1);
    }
}

fn change_each_list(
    smallest: &mut Recipe,
    mut change: impl FnMut(&mut Recipe, &dyn Fn(&mut Recipe) -> Option<&mut Vec<Piece>>),
) {
    let lists = smallest.piece_lists().len();
    for list in 0..lists {
        let mut visited = 0usize;
        loop {
            let paths = smallest
                .piece_lists()
                .into_iter()
                .nth(list)
                .map_or_else(Vec::new, |pieces| every_path(pieces));
            let Some(path) = paths.get(visited).cloned() else {
                break;
            };
            change(smallest, &|recipe: &mut Recipe| {
                recipe
                    .piece_lists()
                    .into_iter()
                    .nth(list)
                    .and_then(|pieces| list_at(pieces, &path))
            });
            visited = visited.saturating_add(1);
        }
    }
}

fn with_simpler_pieces(smallest: &mut Recipe, still_costs: &mut impl FnMut(&Recipe) -> bool) {
    change_each_list(smallest, |smallest, list_in| {
        let mut at = 0usize;
        while let Some(piece) = list_in(smallest).and_then(|list| list.get(at).cloned()) {
            let mut replaced = false;
            for simpler in simpler_than(&piece) {
                let mut candidate = smallest.clone();
                if let Some(list) = list_in(&mut candidate) {
                    list.splice(at..=at, simpler);
                    *list = joined(std::mem::take(list));
                }
                if candidate != *smallest && still_costs(&candidate) {
                    *smallest = candidate;
                    replaced = true;
                    break;
                }
            }
            if !replaced {
                at = at.saturating_add(1);
            }
        }
    });
}

fn simpler_than(piece: &Piece) -> Vec<Vec<Piece>> {
    let mut simpler = vec![Vec::new()];
    let one_share = |times: Times| match times {
        Times::Scaled(share) if share > 1 => Some(Times::Scaled(1)),
        Times::Fixed(count) if count > 1 => Some(Times::Fixed(count >> 1)),
        Times::Scaled(_) | Times::Fixed(_) => None,
    };
    match piece {
        Piece::Literal(_) => {}
        Piece::Number(_) => simpler.push(vec![Piece::Literal(b"1".to_vec())]),
        Piece::Coded { body, .. } => simpler.push(body.clone()),
        Piece::Repeated { body, times } => {
            simpler.push(body.clone());
            simpler.extend(one_share(*times).map(|times| {
                vec![Piece::Repeated {
                    body: body.clone(),
                    times,
                }]
            }));
        }
        Piece::Nested {
            open,
            core,
            close,
            times,
        } => {
            simpler.push(core.clone());
            simpler.push(vec![Piece::Repeated {
                body: [open.clone(), core.clone(), close.clone()].concat(),
                times: *times,
            }]);
            for body in [open, close] {
                simpler.push(vec![Piece::Repeated {
                    body: body.clone(),
                    times: *times,
                }]);
            }
            simpler.extend(one_share(*times).map(|times| {
                vec![Piece::Nested {
                    open: open.clone(),
                    core: core.clone(),
                    close: close.clone(),
                    times,
                }]
            }));
        }
    }
    simpler
}

fn with_shorter_literals(smallest: &mut Recipe, still_costs: &mut impl FnMut(&Recipe) -> bool) {
    change_each_list(smallest, |smallest, list_in| {
        let pieces = list_in(smallest).map_or(0, |list| list.len());
        for at in 0..pieces {
            let length_in =
                |recipe: &mut Recipe| match list_in(recipe).and_then(|list| list.get(at)) {
                    Some(Piece::Literal(bytes)) => bytes.len(),
                    _ => 0,
                };
            let mut cut = length_in(smallest).next_power_of_two() >> 1;
            while cut > 0 {
                let mut from = 0usize;
                while from < length_in(smallest) {
                    let mut candidate = smallest.clone();
                    if let Some(Piece::Literal(bytes)) =
                        list_in(&mut candidate).and_then(|list| list.get_mut(at))
                    {
                        let end = from.saturating_add(cut).min(bytes.len());
                        bytes.drain(from..end);
                    }
                    if still_costs(&candidate) {
                        *smallest = candidate;
                    } else {
                        from = from.saturating_add(cut);
                    }
                }
                cut >>= 1;
            }
        }
    });
}
