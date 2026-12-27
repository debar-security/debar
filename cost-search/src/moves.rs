use std::ops::Range;

use crate::assembling::Assembly;
use crate::piece_lists::{Step, joined, list_at, steps_below};
use crate::random_choices::RandomChoices;
use crate::recipe::{EVERY_CODE, NumberForm, Numbering, Part, Piece, Recipe, Times};
use crate::stretches::{some_field, some_stretch, token};

const MOST_MOVES_AT_ONCE: usize = 4;
const LARGEST_SHARE: u32 = 64;
const FIXED_COPIES: [u32; 5] = [1, 2, 4, 16, 64];
const STEPS: [u32; 6] = [1, 1, 1, 2, 16, 512];
const FIRSTS: [u32; 4] = [0, 1, 1, 2];
const TELLING_BYTES: [u8; 8] = [0x00, 0xff, b' ', b'\n', b'\\', b'"', b'0', 0x80];
const FORMS: [NumberForm; 9] = [
    NumberForm::Decimal,
    NumberForm::Decimal,
    NumberForm::Decimal,
    NumberForm::Letters,
    NumberForm::Hexadecimal { digits: 4 },
    NumberForm::LittleEndian { bytes: 2 },
    NumberForm::LittleEndian { bytes: 4 },
    NumberForm::BigEndian { bytes: 2 },
    NumberForm::BigEndian { bytes: 4 },
];

#[derive(Clone, Copy)]
enum Move {
    RepeatAStretch,
    NestAStretch,
    NumberAField,
    CopyAFieldOverAnother,
    RunOfAStretch,
    RemoveAStretch,
    CopyAStretchElsewhere,
    SpliceAStretch,
    SplicePieces,
    ChangeBytes,
    ChangeTimes,
    Unwrap,
    RemoveAPiece,
    CutTheTail,
    CodeAStretch,
    RepeatAPart,
    RemoveAPart,
    CopyAPart,
    AddADonorsPart,
}

const WEIGHTED_MOVES: [(usize, Move); 19] = [
    (12, Move::RepeatAStretch),
    (5, Move::NestAStretch),
    (8, Move::NumberAField),
    (4, Move::CopyAFieldOverAnother),
    (4, Move::RunOfAStretch),
    (4, Move::RemoveAStretch),
    (4, Move::CopyAStretchElsewhere),
    (5, Move::SpliceAStretch),
    (4, Move::SplicePieces),
    (3, Move::ChangeBytes),
    (4, Move::ChangeTimes),
    (1, Move::Unwrap),
    (2, Move::RemoveAPiece),
    (2, Move::CutTheTail),
    (1, Move::CodeAStretch),
    (4, Move::RepeatAPart),
    (2, Move::RemoveAPart),
    (1, Move::CopyAPart),
    (2, Move::AddADonorsPart),
];

pub fn changed(recipe: &Recipe, donor: &Recipe, random: &mut RandomChoices) -> Recipe {
    let mut child = recipe.clone();
    for _ in 0..random.between(1, MOST_MOVES_AT_ONCE) {
        make_a_move(&mut child, donor, random);
    }
    if !child.grows() {
        apply(Move::RepeatAStretch, &mut child, donor, random);
    }
    child
}

fn make_a_move(recipe: &mut Recipe, donor: &Recipe, random: &mut RandomChoices) {
    if let Some(chosen) = random.weighted(&WEIGHTED_MOVES) {
        apply(chosen, recipe, donor, random);
    }
}

fn apply(chosen: Move, recipe: &mut Recipe, donor: &Recipe, random: &mut RandomChoices) {
    match chosen {
        Move::RepeatAStretch => on_a_stretch(recipe, random, some_stretch, |stretch, random| {
            vec![Piece::Repeated {
                body: vec![Piece::Literal(stretch)],
                times: some_times(random),
            }]
        }),
        Move::NestAStretch => on_a_stretch(recipe, random, some_stretch, |stretch, random| {
            nested(&stretch, random)
        }),
        Move::NumberAField => number_a_field(recipe, random),
        Move::CopyAFieldOverAnother => copy_a_field_over_another(recipe, random),
        Move::RunOfAStretch => on_a_stretch(recipe, random, some_stretch, |stretch, random| {
            let run = stretch.iter().copied().take(random.between(1, 4)).collect();
            vec![
                Piece::Literal(stretch),
                Piece::Repeated {
                    body: vec![Piece::Literal(run)],
                    times: Times::Scaled(some_share(random)),
                },
            ]
        }),
        Move::RemoveAStretch => {
            on_a_stretch(recipe, random, some_stretch, |_, _| Vec::new());
        }
        Move::CopyAStretchElsewhere => {
            let copied = stretch_of(recipe, random);
            insert(recipe, copied, random);
        }
        Move::SpliceAStretch => {
            let spliced = stretch_of(donor, random);
            insert(recipe, spliced, random);
        }
        Move::SplicePieces => {
            let spliced = pieces_of(donor, random);
            insert(recipe, spliced, random);
        }
        Move::ChangeBytes => on_a_stretch(recipe, random, some_field, |field, random| {
            let with = if random.one_in(2) {
                random.one_of(&TELLING_BYTES).copied().unwrap_or(0)
            } else {
                random.byte()
            };
            vec![Piece::Literal(vec![with; field.len()])]
        }),
        Move::ChangeTimes => change_times(recipe, random),
        Move::Unwrap => on_a_piece(recipe, random, |piece, _| match piece {
            Piece::Repeated { body, .. } | Piece::Coded { body, .. } => body,
            Piece::Nested {
                mut open,
                core,
                close,
                ..
            } => {
                open.extend(core);
                open.extend(close);
                open
            }
            Piece::Literal(_) | Piece::Number(_) => vec![piece],
        }),
        Move::RemoveAPiece => on_a_piece(recipe, random, |_, _| Vec::new()),
        Move::CutTheTail => cut_the_tail(recipe, random),
        Move::CodeAStretch => on_a_stretch(recipe, random, some_stretch, |stretch, random| {
            let body = vec![Piece::Literal(stretch)];
            random
                .one_of(&EVERY_CODE)
                .map_or_else(Vec::new, |code| vec![Piece::Coded { code: *code, body }])
        }),
        Move::RepeatAPart => repeat_a_part(recipe, random),
        Move::RemoveAPart => {
            if recipe.parts.len() > 1 {
                let removed = random.below(recipe.parts.len());
                recipe.parts.remove(removed);
            }
        }
        Move::CopyAPart => {
            if let Some(part) = random.one_of(&recipe.parts).cloned() {
                recipe.parts.push(part);
            }
        }
        Move::AddADonorsPart => add_a_donors_part(recipe, donor, random),
    }
}

fn some_share(random: &mut RandomChoices) -> u32 {
    if random.one_in(4) {
        1 << random.below(6)
    } else {
        1
    }
}

fn some_times(random: &mut RandomChoices) -> Times {
    if random.one_in(5) {
        Times::Fixed(random.one_of(&FIXED_COPIES).copied().unwrap_or(2))
    } else {
        Times::Scaled(some_share(random))
    }
}

fn nested(stretch: &[u8], random: &mut RandomChoices) -> Vec<Piece> {
    let first = random.below(stretch.len().saturating_add(1));
    let second = random.below(stretch.len().saturating_add(1));
    let (open_end, close_start) = (first.min(second), first.max(second));
    let taken = |range: Range<usize>| {
        vec![Piece::Literal(
            stretch.get(range).unwrap_or_default().to_vec(),
        )]
    };
    vec![Piece::Nested {
        open: taken(0..open_end),
        core: taken(open_end..close_start),
        close: taken(close_start..stretch.len()),
        times: Times::Scaled(some_share(random)),
    }]
}

fn number_a_field(recipe: &mut Recipe, random: &mut RandomChoices) {
    let numbering = Numbering {
        written_as: random
            .one_of(&FORMS)
            .copied()
            .unwrap_or(NumberForm::Decimal),
        first: random.one_of(&FIRSTS).copied().unwrap_or(1),
        step: random.one_of(&STEPS).copied().unwrap_or(1),
    };
    let choose = if random.one_in(4) {
        some_stretch
    } else {
        some_field
    };
    on_a_stretch(recipe, random, choose, |field, random| {
        if random.one_in(4) {
            vec![Piece::Literal(field), Piece::Number(numbering)]
        } else {
            vec![Piece::Number(numbering)]
        }
    });
}

fn copy_a_field_over_another(recipe: &mut Recipe, random: &mut RandomChoices) {
    let Some(literal) = some_literal(recipe, random) else {
        return;
    };
    let field = token(&literal, random);
    let copied = literal.get(field).unwrap_or_default().to_vec();
    on_a_stretch(recipe, random, token, |_, _| vec![Piece::Literal(copied)]);
}

fn cut_the_tail(recipe: &mut Recipe, random: &mut RandomChoices) {
    if let Some(list) = some_piece_list(recipe, random) {
        let kept = random.below(list.len()).saturating_add(1);
        list.truncate(kept);
        if let Some(Piece::Literal(bytes)) = list.last_mut() {
            let kept = random.below(bytes.len().saturating_add(1));
            bytes.truncate(kept);
        }
    }
}

fn repeat_a_part(recipe: &mut Recipe, random: &mut RandomChoices) {
    if recipe.assembly == Assembly::OneFile {
        return;
    }
    let numbered = random.one_in(2);
    let times = some_times(random);
    let chosen = random.below(recipe.parts.len());
    if let Some(part) = recipe.parts.get_mut(chosen) {
        part.times = times;
        if numbered {
            part.name.push(Piece::Number(Numbering {
                written_as: NumberForm::Decimal,
                first: 0,
                step: 1,
            }));
        }
    }
}

fn add_a_donors_part(recipe: &mut Recipe, donor: &Recipe, random: &mut RandomChoices) {
    if recipe.assembly == Assembly::OneFile {
        return;
    }
    if let Some(mut part) = random.one_of(&donor.parts).cloned() {
        if part.name.is_empty() {
            part.name = vec![Piece::Literal(b"added".to_vec())];
        }
        recipe.parts.push(part);
    }
}

fn change_times(recipe: &mut Recipe, random: &mut RandomChoices) {
    let change = |times: Times, random: &mut RandomChoices| match times {
        Times::Fixed(_) => some_times(random),
        Times::Scaled(share) => match random.below(3) {
            0 => Times::Scaled(share.saturating_mul(2).min(LARGEST_SHARE)),
            1 => Times::Scaled((share >> 1).max(1)),
            _ => some_times(random),
        },
    };
    on_a_piece(recipe, random, |piece, random| {
        vec![match piece {
            Piece::Repeated { body, times } => Piece::Repeated {
                body,
                times: change(times, random),
            },
            Piece::Nested {
                open,
                core,
                close,
                times,
            } => Piece::Nested {
                open,
                core,
                close,
                times: change(times, random),
            },
            other @ (Piece::Literal(_) | Piece::Number(_) | Piece::Coded { .. }) => other,
        }]
    });
}

fn stretch_of(recipe: &Recipe, random: &mut RandomChoices) -> Vec<Piece> {
    some_literal(recipe, random).map_or_else(Vec::new, |literal| {
        let stretch = some_stretch(&literal, random);
        vec![Piece::Literal(
            literal.get(stretch).unwrap_or_default().to_vec(),
        )]
    })
}

fn pieces_of(recipe: &Recipe, random: &mut RandomChoices) -> Vec<Piece> {
    let mut donor = recipe.clone();
    some_piece_list(&mut donor, random).map_or_else(Vec::new, |list| {
        let from = random.below(list.len());
        let count = random.between(1, 3);
        list.iter().skip(from).take(count).cloned().collect()
    })
}

fn insert(recipe: &mut Recipe, inserted: Vec<Piece>, random: &mut RandomChoices) {
    on_a_stretch(recipe, random, some_stretch, |stretch, random| {
        let mut pieces = inserted;
        if random.one_in(2) {
            pieces.push(Piece::Literal(stretch));
        } else {
            pieces.insert(0, Piece::Literal(stretch));
        }
        pieces
    });
}

fn some_literal(recipe: &Recipe, random: &mut RandomChoices) -> Option<Vec<u8>> {
    let mut read = recipe.clone();
    let list = some_piece_list(&mut read, random)?;
    let literals: Vec<&Vec<u8>> = list
        .iter()
        .filter_map(|piece| match piece {
            Piece::Literal(bytes) if !bytes.is_empty() => Some(bytes),
            _ => None,
        })
        .collect();
    random.one_of(&literals).map(|bytes| (*bytes).clone())
}

fn on_a_stretch(
    recipe: &mut Recipe,
    random: &mut RandomChoices,
    choose: fn(&[u8], &mut RandomChoices) -> Range<usize>,
    change: impl FnOnce(Vec<u8>, &mut RandomChoices) -> Vec<Piece>,
) {
    let Some(list) = some_piece_list(recipe, random) else {
        return;
    };
    let literals: Vec<usize> = list
        .iter()
        .enumerate()
        .filter(|(_, piece)| matches!(piece, Piece::Literal(bytes) if !bytes.is_empty()))
        .map(|(at, _)| at)
        .collect();
    let Some(at) = random.one_of(&literals).copied() else {
        return;
    };
    let Some(Piece::Literal(bytes)) = list.get(at) else {
        return;
    };
    let stretch = choose(bytes, random);
    let before = bytes.get(..stretch.start).unwrap_or_default().to_vec();
    let after = bytes.get(stretch.end..).unwrap_or_default().to_vec();
    let chosen = bytes.get(stretch).unwrap_or_default().to_vec();
    let mut replacing = vec![Piece::Literal(before)];
    replacing.extend(change(chosen, random));
    replacing.push(Piece::Literal(after));
    list.splice(at..=at, joined(replacing));
}

fn on_a_piece(
    recipe: &mut Recipe,
    random: &mut RandomChoices,
    change: impl FnOnce(Piece, &mut RandomChoices) -> Vec<Piece>,
) {
    let Some(list) = some_piece_list(recipe, random) else {
        return;
    };
    let at = random.below(list.len());
    if at < list.len() {
        let piece = list.remove(at);
        let replacing = change(piece, random);
        list.splice(at..at, replacing);
    }
}

fn some_piece_list<'r>(
    recipe: &'r mut Recipe,
    random: &mut RandomChoices,
) -> Option<&'r mut Vec<Piece>> {
    let names_matter = recipe.assembly != Assembly::OneFile;
    let chosen = random.below(recipe.parts.len());
    let Part { name, contents, .. } = recipe.parts.get_mut(chosen)?;
    let list = if names_matter && random.one_in(4) {
        name
    } else {
        contents
    };
    let path = some_path(list, random);
    list_at(list, &path)
}

fn some_path(list: &[Piece], random: &mut RandomChoices) -> Vec<Step> {
    let mut path = Vec::new();
    let mut within = list;
    loop {
        let below = steps_below(within);
        if random.one_in(3) {
            return path;
        }
        let Some((step, list)) = random.one_of(&below).copied() else {
            return path;
        };
        path.push(step);
        within = list;
    }
}
