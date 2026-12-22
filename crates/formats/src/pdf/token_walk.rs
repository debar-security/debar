use crate::pdf::searchable::Searchable;
use crate::pdf::tokens::{WalkedByte, is_line_end, walked_byte};

pub struct TokenWalk<'t, T: Searchable + ?Sized> {
    text: &'t T,
    end: u64,
    lines_skipped: Option<LinesSkipped>,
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

pub struct ReadPastLines<R>(Option<(u64, R)>);

impl<R> Default for ReadPastLines<R> {
    fn default() -> Self {
        Self(None)
    }
}

impl<R: Copy> ReadPastLines<R> {
    pub fn read(&self, token: Token) -> Option<R> {
        self.0
            .filter(|(at, _)| token.past_lines && *at == token.at)
            .map(|(_, read)| read)
    }

    pub fn keep(&mut self, token: Token, read: R) {
        if token.past_lines {
            self.0 = Some((token.at, read));
        }
    }
}

impl<'t, T: Searchable + ?Sized> TokenWalk<'t, T> {
    pub const fn until(text: &'t T, end: u64) -> Self {
        Self {
            text,
            end,
            lines_skipped: None,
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
        if let Some(skipped) = self.lines_skipped.filter(|skipped| skipped.pass(from)) {
            return skipped.to;
        }
        let to = self.object_after_skipping_lines(from);
        self.lines_skipped = Some(LinesSkipped { from, to });
        to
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
