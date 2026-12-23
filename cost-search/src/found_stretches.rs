use std::collections::BTreeSet;

use crate::projection::as_float;
use crate::recipe::{Piece, Recipe, Times};

const SHARE_OF_ITS_DENSITY: f64 = 0.5;
const SHARE_OF_ITS_WORDS: f64 = 0.7;
const LEAST_LETTERS_IN_A_WORD: usize = 3;
const MOST_BYTES_COMPARED: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq)]
pub struct FoundStretches {
    words: Vec<Dense>,
    parts: Option<f64>,
    share: f64,
}

#[derive(Debug, Clone, PartialEq)]
struct Dense {
    word: Vec<u8>,
    density: f64,
}

impl FoundStretches {
    #[must_use]
    pub fn of(smallest: &Recipe, scale: u32) -> Self {
        let written = smallest
            .written_plainly(scale, MOST_BYTES_COMPARED)
            .unwrap_or_default();
        Self {
            words: repeated_words(smallest)
                .into_iter()
                .map(|word| Dense {
                    density: density(&word, &written),
                    word,
                })
                .collect(),
            parts: smallest
                .parts
                .iter()
                .any(|part| part.times.is_scaled())
                .then(|| parts_to_a_byte(smallest, scale)),
            share: SHARE_OF_ITS_DENSITY,
        }
    }

    #[must_use]
    pub fn are_the_stretches_of(&self, other: &Self) -> bool {
        let shared = self
            .words
            .iter()
            .filter(|dense| other.words.iter().any(|held| held.word == dense.word))
            .count();
        self.parts.is_some() == other.parts.is_some()
            && is_most(shared, self.words.len())
            && is_most(shared, other.words.len())
    }

    pub fn recognise_thinner_ones(&mut self) {
        self.share *= 0.5;
    }

    #[must_use]
    pub fn removed_from(&self, recipe: &Recipe) -> Recipe {
        let mut without = recipe.clone();
        for list in without.piece_lists() {
            for dense in &self.words {
                remove_word(list, &dense.word);
            }
        }
        if self.words.is_empty() {
            for part in &mut without.parts {
                part.times = Times::Fixed(1);
            }
        }
        without
    }

    #[must_use]
    pub fn fill(&self, recipe: &Recipe, scale: u32) -> bool {
        if self.words.is_empty() && self.parts.is_none() {
            return false;
        }
        let as_many_parts = self
            .parts
            .is_none_or(|parts| parts_to_a_byte(recipe, scale) >= parts * self.share);
        if !as_many_parts {
            return false;
        }
        let Ok(written) = recipe.written_plainly(scale, MOST_BYTES_COMPARED) else {
            return false;
        };
        let as_dense = self
            .words
            .iter()
            .filter(|dense| density(&dense.word, &written) >= dense.density * self.share)
            .count();
        is_most(as_dense, self.words.len())
    }
}

fn is_most(count: usize, of: usize) -> bool {
    as_count(count) >= as_count(of) * SHARE_OF_ITS_WORDS
}

fn parts_to_a_byte(recipe: &Recipe, scale: u32) -> f64 {
    recipe
        .built(scale, MOST_BYTES_COMPARED)
        .map_or(0.0, |built| {
            as_count(built.parts.len()) / as_count(built.written).max(1.0)
        })
}

fn as_count(count: usize) -> f64 {
    as_float(u64::try_from(count).unwrap_or(u64::MAX))
}

fn repeated_words(recipe: &Recipe) -> BTreeSet<Vec<u8>> {
    let mut words = BTreeSet::new();
    for part in &recipe.parts {
        for pieces in [&part.name, &part.contents] {
            collect(pieces, part.times.is_scaled(), &mut words);
        }
    }
    words
}

fn collect(pieces: &[Piece], is_repeated: bool, words: &mut BTreeSet<Vec<u8>>) {
    for piece in pieces {
        match piece {
            Piece::Literal(bytes) if is_repeated => words.extend(words_of(bytes)),
            Piece::Literal(_) | Piece::Number(_) => {}
            Piece::Repeated { body, times } => {
                collect(body, is_repeated || times.is_scaled(), words);
            }
            Piece::Nested {
                open,
                core,
                close,
                times,
            } => {
                collect(open, is_repeated || times.is_scaled(), words);
                collect(core, is_repeated, words);
                collect(close, is_repeated || times.is_scaled(), words);
            }
            Piece::Coded { body, .. } => collect(body, is_repeated, words),
        }
    }
}

fn remove_word(pieces: &mut [Piece], word: &[u8]) {
    for piece in pieces {
        match piece {
            Piece::Number(_) => {}
            Piece::Literal(bytes) => {
                let mut kept = Vec::new();
                let mut rest = bytes.as_slice();
                while let Some((first, after)) = rest.split_first() {
                    if let Some(after_the_word) = rest.strip_prefix(word) {
                        rest = after_the_word;
                    } else {
                        kept.push(*first);
                        rest = after;
                    }
                }
                *bytes = kept;
            }
            Piece::Repeated { body, .. } | Piece::Coded { body, .. } => remove_word(body, word),
            Piece::Nested {
                open, core, close, ..
            } => {
                for list in [open, core, close] {
                    remove_word(list, word);
                }
            }
        }
    }
}

fn words_of(literal: &[u8]) -> Vec<Vec<u8>> {
    let words: Vec<Vec<u8>> = literal
        .split(|byte| !byte.is_ascii_alphabetic())
        .filter(|word| word.len() >= LEAST_LETTERS_IN_A_WORD)
        .map(<[u8]>::to_vec)
        .collect();
    if words.is_empty() && !literal.is_empty() {
        vec![literal.to_vec()]
    } else {
        words
    }
}

fn density(word: &[u8], written: &[u8]) -> f64 {
    let count = written
        .windows(word.len().max(1))
        .filter(|window| *window == word)
        .count();
    as_count(count) / as_count(written.len()).max(1.0)
}
