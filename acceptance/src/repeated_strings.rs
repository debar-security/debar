use std::collections::HashMap;
use std::ops::Range;

const MATCH_SEARCH_DEPTH: usize = 32;
const HASHED_BYTES: usize = 3;

pub(crate) enum Token {
    Literal(u8),
    Match { length: usize, offset: usize },
}

type Chains = HashMap<[u8; HASHED_BYTES], Vec<usize>>;

pub(crate) fn tokens(
    contents: &[u8],
    range: Range<usize>,
    farthest: usize,
    shortest: usize,
    longest: usize,
) -> Vec<Token> {
    let mut chains = Chains::new();
    for at in range.start.saturating_sub(farthest)..range.start {
        remember(contents, at, &mut chains);
    }
    let mut tokens = Vec::new();
    let mut at = range.start;
    while at < range.end {
        let most = range.end.wrapping_sub(at).min(longest);
        let (length, offset) = longest_match(contents, at, most, farthest, &chains);
        if length >= shortest.max(HASHED_BYTES) {
            for covered in at..at.wrapping_add(length) {
                remember(contents, covered, &mut chains);
            }
            tokens.push(Token::Match { length, offset });
            at = at.wrapping_add(length);
        } else {
            remember(contents, at, &mut chains);
            tokens.push(Token::Literal(contents.get(at).copied().unwrap_or(0)));
            at = at.wrapping_add(1);
        }
    }
    tokens
}

fn key(contents: &[u8], at: usize) -> Option<[u8; HASHED_BYTES]> {
    contents
        .get(at..at.wrapping_add(HASHED_BYTES))
        .and_then(|bytes| bytes.try_into().ok())
}

fn remember(contents: &[u8], at: usize, chains: &mut Chains) {
    if let Some(key) = key(contents, at) {
        chains.entry(key).or_default().push(at);
    }
}

fn longest_match(
    contents: &[u8],
    at: usize,
    most: usize,
    farthest: usize,
    chains: &Chains,
) -> (usize, usize) {
    let Some(candidates) = key(contents, at).and_then(|key| chains.get(&key)) else {
        return (0, 0);
    };
    let mut best = (0, 0);
    for earlier in candidates.iter().rev().take(MATCH_SEARCH_DEPTH) {
        let offset = at.wrapping_sub(*earlier);
        if offset > farthest || offset == 0 {
            continue;
        }
        let length = (0..most)
            .take_while(|index| {
                contents.get(earlier.wrapping_add(*index)) == contents.get(at.wrapping_add(*index))
            })
            .count();
        if length > best.0 {
            best = (length, offset);
        }
    }
    best
}
