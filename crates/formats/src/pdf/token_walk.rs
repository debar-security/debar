use crate::pdf::searchable::Searchable;
use crate::pdf::tokens::{WalkedByte, is_line_end, walked_byte};

const STRETCHES_KEPT: usize = 4;

pub struct TokenWalk<'t, T: Searchable + ?Sized> {
    text: &'t T,
    end: u64,
    lines_skipped: [Option<LinesSkipped>; STRETCHES_KEPT],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Token {
    pub at: u64,
    pub past_lines: bool,
}

#[derive(Clone, Copy)]
struct LinesSkipped {
    from: u64,
    to: Option<u64>,
}

impl LinesSkipped {
    fn pass(self, at: u64) -> bool {
        self.from <= at && self.to.is_none_or(|to| at < to)
    }
}

pub struct ReadAtTokens<R> {
    near: Option<(u64, R)>,
    past_lines: Option<(u64, R)>,
}

impl<R> Default for ReadAtTokens<R> {
    fn default() -> Self {
        Self {
            near: None,
            past_lines: None,
        }
    }
}

impl<R: Copy> ReadAtTokens<R> {
    pub fn read(&self, token: Token) -> Option<R> {
        let kept = if token.past_lines {
            self.past_lines
        } else {
            self.near
        };
        kept.filter(|(at, _)| *at == token.at).map(|(_, read)| read)
    }

    pub fn keep(&mut self, token: Token, read: R) {
        let kept = Some((token.at, read));
        if token.past_lines {
            self.past_lines = kept;
        } else {
            self.near = kept;
        }
    }
}

impl<'t, T: Searchable + ?Sized> TokenWalk<'t, T> {
    pub const fn until(text: &'t T, end: u64) -> Self {
        Self {
            text,
            end,
            lines_skipped: [None; STRETCHES_KEPT],
        }
    }

    pub fn next_object(&mut self, from: u64) -> Option<Token> {
        let mut at = from;
        let mut in_object = true;
        while at < self.end {
            match walked_byte(self.text.scanned_byte(at)?) {
                WalkedByte::LineSkip => {
                    return self.object_after_the_lines_skipped(at).map(|at| Token {
                        at,
                        past_lines: true,
                    });
                }
                WalkedByte::Separator => in_object = false,
                WalkedByte::InAToken if in_object => {}
                WalkedByte::ObjectStart | WalkedByte::InAToken => {
                    return Some(Token {
                        at,
                        past_lines: false,
                    });
                }
            }
            at = at.checked_add(1)?;
        }
        None
    }

    fn object_after_the_lines_skipped(&mut self, from: u64) -> Option<u64> {
        let kept = self
            .lines_skipped
            .iter()
            .position(|kept| kept.is_some_and(|skipped| skipped.pass(from)));
        if let Some(used_last) = self
            .lines_skipped
            .get_mut(..=kept.unwrap_or(STRETCHES_KEPT - 1))
        {
            used_last.rotate_right(1);
        }
        if kept.is_none() {
            let to = self.object_after_skipping_lines(from);
            if let Some(first) = self.lines_skipped.first_mut() {
                *first = Some(LinesSkipped { from, to });
            }
        }
        self.lines_skipped.first().copied().flatten()?.to
    }

    fn object_after_skipping_lines(&self, from: u64) -> Option<u64> {
        let mut at = from;
        while at < self.end {
            match walked_byte(self.text.scanned_byte(at)?) {
                WalkedByte::LineSkip => at = self.next_line_start(at)?,
                WalkedByte::Separator => at = at.checked_add(1)?,
                WalkedByte::ObjectStart | WalkedByte::InAToken => return Some(at),
            }
        }
        None
    }

    fn next_line_start(&self, from: u64) -> Option<u64> {
        let mut at = from;
        while !is_line_end(self.text.scanned_byte(at)?) {
            at = at.checked_add(1).filter(|at| *at < self.end)?;
        }
        while is_line_end(self.text.scanned_byte(at)?) {
            at = at.checked_add(1).filter(|at| *at < self.end)?;
        }
        Some(at)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

    use super::TokenWalk;
    use crate::pdf::drawn_texts::drawing;
    use crate::pdf::searchable::Searchable;
    use crate::pdf::tokens::next_object;

    #[test]
    fn walking_on_from_place_to_place_finds_what_starting_afresh_at_each_finds() {
        const BYTES: [u8; 12] = *b"%%\n\n\r a/([\x00<";
        let mut drawn = drawing(3);
        for _ in 0..200_000 {
            let text: Vec<u8> = (0..=drawn(24))
                .map(|_| BYTES.get(drawn(BYTES.len())).copied().unwrap())
                .collect();
            let end = text.as_slice().length() - u64::try_from(drawn(2)).unwrap();
            let mut walk = TokenWalk::until(text.as_slice(), end);
            for from in (0..end).filter(|_| drawn(3) > 0).collect::<Vec<_>>() {
                assert_eq!(
                    walk.next_object(from).map(|token| token.at),
                    next_object(text.as_slice(), from, end - from),
                    "{:?} from {from} to {end}",
                    String::from_utf8_lossy(&text)
                );
            }
        }
    }
}
