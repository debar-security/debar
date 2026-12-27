use crate::recipe::Piece;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Step {
    pub piece: usize,
    pub into: Inside,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Inside {
    Body,
    Open,
    Core,
    Close,
}

#[must_use]
pub fn steps_below(list: &[Piece]) -> Vec<(Step, &[Piece])> {
    let mut steps = Vec::new();
    for (piece, held) in list.iter().enumerate() {
        let mut step = |into, list| steps.push((Step { piece, into }, list));
        match held {
            Piece::Literal(_) | Piece::Number(_) => {}
            Piece::Repeated { body, .. } | Piece::Coded { body, .. } => {
                step(Inside::Body, body.as_slice());
            }
            Piece::Nested {
                open, core, close, ..
            } => {
                step(Inside::Open, open.as_slice());
                step(Inside::Core, core.as_slice());
                step(Inside::Close, close.as_slice());
            }
        }
    }
    steps
}

pub fn list_at<'l>(list: &'l mut Vec<Piece>, path: &[Step]) -> Option<&'l mut Vec<Piece>> {
    let Some((step, rest)) = path.split_first() else {
        return Some(list);
    };
    let below = match (list.get_mut(step.piece)?, step.into) {
        (Piece::Repeated { body, .. } | Piece::Coded { body, .. }, Inside::Body) => body,
        (Piece::Nested { open, .. }, Inside::Open) => open,
        (Piece::Nested { core, .. }, Inside::Core) => core,
        (Piece::Nested { close, .. }, Inside::Close) => close,
        _ => return None,
    };
    list_at(below, rest)
}

#[must_use]
pub fn every_path(list: &[Piece]) -> Vec<Vec<Step>> {
    let mut paths = vec![Vec::new()];
    for (step, below) in steps_below(list) {
        for deeper in every_path(below) {
            let mut path = vec![step];
            path.extend(deeper);
            paths.push(path);
        }
    }
    paths
}

#[must_use]
pub fn joined(pieces: Vec<Piece>) -> Vec<Piece> {
    let mut into: Vec<Piece> = Vec::new();
    for piece in pieces {
        match (into.last_mut(), piece) {
            (_, Piece::Literal(bytes)) if bytes.is_empty() => {}
            (Some(Piece::Literal(held)), Piece::Literal(bytes)) => held.extend(bytes),
            (_, piece) => into.push(piece),
        }
    }
    into
}
