use std::collections::BTreeMap;

const MATCH_SEARCH_DEPTH: usize = 32;
const HASHED_BYTES: usize = 3;

type Chains = BTreeMap<[u8; HASHED_BYTES], Vec<usize>>;

pub(crate) struct Matcher<'c> {
    contents: &'c [u8],
    chains: Chains,
    farthest: usize,
}

impl<'c> Matcher<'c> {
    pub(crate) fn new(contents: &'c [u8], start: usize, farthest: usize) -> Self {
        let mut matcher = Self {
            contents,
            chains: Chains::new(),
            farthest,
        };
        for at in start.saturating_sub(farthest)..start {
            matcher.remember(at);
        }
        matcher
    }

    pub(crate) fn remember(&mut self, at: usize) {
        if let Some(key) = key(self.contents, at) {
            self.chains.entry(key).or_default().push(at);
        }
    }

    pub(crate) fn longest(&self, at: usize, most: usize) -> (usize, usize) {
        longest_match(self.contents, at, most, self.farthest, &self.chains)
    }

    pub(crate) fn length_at(&self, at: usize, offset: usize, most: usize) -> usize {
        if offset == 0 || offset > at || offset > self.farthest {
            return 0;
        }
        let earlier = at.wrapping_sub(offset);
        (0..most)
            .take_while(|index| {
                self.contents.get(earlier.wrapping_add(*index))
                    == self.contents.get(at.wrapping_add(*index))
            })
            .count()
    }
}

fn key(contents: &[u8], at: usize) -> Option<[u8; HASHED_BYTES]> {
    contents
        .get(at..at.wrapping_add(HASHED_BYTES))
        .and_then(|bytes| bytes.try_into().ok())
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
