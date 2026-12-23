use crate::pdf::searchable::Searchable;
use crate::pdf::syntax::lexer::{Lexer, Token};

const TIMES_A_TEXT_MAY_BE_COVERED: u64 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectsHeld {
    pub first: u64,
    pub count: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Member {
    pub start: u64,
    pub end: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MembersCoverOneAnother;

#[derive(Debug)]
pub struct MembersWalk {
    first: u64,
    left: u64,
    header_at: u64,
    covered: u64,
}

impl MembersWalk {
    pub const fn over(held: ObjectsHeld) -> Self {
        Self {
            first: held.first,
            left: held.count,
            header_at: 0,
            covered: 0,
        }
    }

    pub fn next<T: Searchable + ?Sized>(
        &mut self,
        text: &T,
    ) -> Result<Option<Member>, MembersCoverOneAnother> {
        if self.left == 0 {
            return Ok(None);
        }
        self.left = self.left.saturating_sub(1);
        let mut header = Lexer::within(text, self.header_at, self.first);
        let Some(offset) = offset_of_a_member(&mut header) else {
            self.left = 0;
            return Ok(None);
        };
        self.header_at = header.at();
        let start = self.first.saturating_add(offset);
        let end = offset_of_a_member(&mut header)
            .filter(|next| *next > offset)
            .map_or_else(|| text.length(), |next| self.first.saturating_add(next))
            .min(text.length());
        self.covered = self.covered.saturating_add(end.saturating_sub(start));
        if self.covered > text.length().saturating_mul(TIMES_A_TEXT_MAY_BE_COVERED) {
            self.left = 0;
            return Err(MembersCoverOneAnother);
        }
        Ok(Some(Member { start, end }))
    }
}

fn offset_of_a_member<T: Searchable + ?Sized>(header: &mut Lexer<'_, T>) -> Option<u64> {
    match (header.next(), header.next()) {
        (Ok(Some(Token::Count(_))), Ok(Some(Token::Count(offset)))) => Some(offset),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn members(text: &[u8], first: u64, count: u64) -> Vec<Result<&[u8], MembersCoverOneAnother>> {
        let mut walk = MembersWalk::over(ObjectsHeld { first, count });
        std::iter::from_fn(|| {
            walk.next(text).transpose().map(|member| {
                member.map(|member| {
                    let at = |at: u64| usize::try_from(at).unwrap();
                    text.get(at(member.start)..at(member.end)).unwrap_or(&[])
                })
            })
        })
        .collect()
    }

    #[test]
    fn each_member_runs_to_the_next_ones_offset_or_the_end() {
        assert_eq!(
            members(b"7 0 8 3 <a><b>", 8, 2),
            [Ok(&b"<a>"[..]), Ok(b"<b>")]
        );
        assert_eq!(
            members(b"7 0 8 3 <a><b>", 8, 9),
            [Ok(&b"<a>"[..]), Ok(b"<b>")]
        );
        assert_eq!(members(b"7 x <a>", 4, 1), []);
        assert_eq!(members(b"7 99 <a>", 5, 1), [Ok(&b""[..])]);
    }

    #[test]
    fn members_that_cover_the_same_bytes_again_and_again_end_the_walk() {
        let text = b"1 0 2 0 3 0 4 0 <a long member that every pair of the header names>";
        assert_eq!(
            members(text, 16, 4),
            [
                Ok(&text[16..]),
                Ok(&text[16..]),
                Err(MembersCoverOneAnother)
            ]
        );
    }
}
