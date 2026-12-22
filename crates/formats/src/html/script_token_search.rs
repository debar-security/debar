use crate::html::script_tokens::{NameId, Token};

const NAME_MARKS: usize = 512;
const BITS_IN_A_WORD: usize = 64;

pub trait TokenSearch {
    fn passes_over(&mut self, block: &BlockHolds) -> bool;

    fn ends_at(&mut self, token: Token) -> bool;
}

#[derive(Debug, Clone, Default)]
pub struct BlockHolds {
    functions_opened: i32,
    fewest_functions_open: i32,
    opening_parenthesis: bool,
    closing_parenthesis: bool,
    comma: bool,
    names_called: [u64; NAME_MARKS / BITS_IN_A_WORD],
}

impl BlockHolds {
    pub fn of(tokens: &[Token]) -> Self {
        let mut holds = Self::default();
        let mut name_before = None;
        for &token in tokens {
            if token.is_punctuation(b'(')
                && let Some(name) = name_before
            {
                holds.mark_the_name(name);
            }
            name_before = None;
            match token {
                Token::Function(_) => {
                    holds.functions_opened = holds.functions_opened.saturating_add(1);
                }
                Token::FunctionEnd => {
                    holds.functions_opened = holds.functions_opened.saturating_sub(1);
                    holds.fewest_functions_open =
                        holds.fewest_functions_open.min(holds.functions_opened);
                }
                Token::Name(name) => name_before = Some(name),
                Token::Punctuation(b'(') => holds.opening_parenthesis = true,
                Token::Punctuation(b')') => holds.closing_parenthesis = true,
                Token::Punctuation(b',') => holds.comma = true,
                _ => {}
            }
        }
        if let Some(name) = name_before {
            holds.mark_the_name(name);
        }
        holds
    }

    fn mark_the_name(&mut self, name: NameId) {
        let (word, bit) = place_of(name);
        if let Some(marks) = self.names_called.get_mut(word) {
            *marks |= bit;
        }
    }

    fn may_call(&self, name: NameId) -> bool {
        let (word, bit) = place_of(name);
        self.names_called
            .get(word)
            .is_some_and(|marks| marks & bit != 0)
    }
}

fn place_of(name: NameId) -> (usize, u64) {
    let mark = usize::try_from(name.0).unwrap_or(0) % NAME_MARKS;
    let bit = u32::try_from(mark % BITS_IN_A_WORD).unwrap_or(0);
    (mark / BITS_IN_A_WORD, 1u64.checked_shl(bit).unwrap_or(0))
}

pub enum Separator {
    OpeningParenthesis,
    ClosingParenthesis,
    Comma,
}

impl TokenSearch for Separator {
    fn passes_over(&mut self, block: &BlockHolds) -> bool {
        !match self {
            Self::OpeningParenthesis => block.opening_parenthesis,
            Self::ClosingParenthesis => block.closing_parenthesis,
            Self::Comma => block.comma,
        }
    }

    fn ends_at(&mut self, token: Token) -> bool {
        token.is_punctuation(match self {
            Self::OpeningParenthesis => b'(',
            Self::ClosingParenthesis => b')',
            Self::Comma => b',',
        })
    }
}

pub struct EndOfTheFunction {
    open: i32,
}

impl EndOfTheFunction {
    pub const fn entered() -> Self {
        Self { open: 1 }
    }
}

impl TokenSearch for EndOfTheFunction {
    fn passes_over(&mut self, block: &BlockHolds) -> bool {
        let stays_open = self.open.saturating_add(block.fewest_functions_open) > 0;
        if stays_open {
            self.open = self.open.saturating_add(block.functions_opened);
        }
        stays_open
    }

    fn ends_at(&mut self, token: Token) -> bool {
        match token {
            Token::Function(_) => self.open = self.open.saturating_add(1),
            Token::FunctionEnd => {
                self.open = self.open.saturating_sub(1);
                return self.open == 0;
            }
            _ => {}
        }
        false
    }
}

pub struct OpeningOfACall {
    called: NameId,
    after_the_name: bool,
}

impl OpeningOfACall {
    pub const fn of(called: NameId) -> Self {
        Self {
            called,
            after_the_name: false,
        }
    }
}

impl TokenSearch for OpeningOfACall {
    fn passes_over(&mut self, block: &BlockHolds) -> bool {
        !self.after_the_name && !block.may_call(self.called)
    }

    fn ends_at(&mut self, token: Token) -> bool {
        let opens_the_call = self.after_the_name && token.is_punctuation(b'(');
        self.after_the_name = token == Token::Name(self.called);
        opens_the_call
    }
}

#[cfg(test)]
mod tests {
    use debar_matching::WorkMeter;

    use super::*;
    use crate::html::script_token_list::TokenList;
    use crate::html::script_tokens::ScopeId;
    use crate::html::view_work::ViewWork;

    const TOKENS: usize = 6_000;
    const DISTINCT_NAMES: u32 = 700;

    struct Drawn(u32);

    impl Drawn {
        fn below(&mut self, most: u32) -> u32 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 17;
            self.0 ^= self.0 << 5;
            self.0.checked_rem(most).unwrap_or(0)
        }

        fn token(&mut self, one_mark_in: u32) -> Token {
            if self.below(one_mark_in) > 0 {
                return Token::Integer(7);
            }
            match self.below(8) {
                0 => Token::Function(ScopeId(0)),
                1 => Token::FunctionEnd,
                2 => Token::Punctuation(b'('),
                3 => Token::Punctuation(b')'),
                4 => Token::Punctuation(b','),
                _ => Token::Name(NameId(self.below(DISTINCT_NAMES))),
            }
        }
    }

    fn first_by_looking_at_each(
        tokens: &[Token],
        from: usize,
        mut search: impl TokenSearch,
    ) -> Option<usize> {
        let searched = tokens.get(from..).unwrap_or_default();
        let found = searched.iter().position(|&token| search.ends_at(token))?;
        Some(from.saturating_add(found))
    }

    #[test]
    fn passing_blocks_over_finds_what_looking_at_every_token_finds() {
        for one_mark_in in [1, 40, 900] {
            let mut drawn = Drawn(0x2545_f491);
            let tokens: Vec<Token> = (0..TOKENS).map(|_| drawn.token(one_mark_in)).collect();
            let mut list = TokenList::new(ViewWork::charged_to(WorkMeter::unlimited()));
            for &token in &tokens {
                list.push(token);
            }
            for from in (0..TOKENS).step_by(37) {
                list.open_around(from);
                let name = NameId(drawn.below(DISTINCT_NAMES));
                assert_eq!(
                    list.find(from, &mut EndOfTheFunction::entered()),
                    first_by_looking_at_each(&tokens, from, EndOfTheFunction::entered()),
                    "the function's end from {from}"
                );
                assert_eq!(
                    list.find(from, &mut OpeningOfACall::of(name)),
                    first_by_looking_at_each(&tokens, from, OpeningOfACall::of(name)),
                    "a call of {name:?} from {from}"
                );
                for separator in [
                    || Separator::OpeningParenthesis,
                    || Separator::ClosingParenthesis,
                    || Separator::Comma,
                ] {
                    assert_eq!(
                        list.find(from, &mut separator()),
                        first_by_looking_at_each(&tokens, from, separator()),
                        "a separator from {from}"
                    );
                }
                assert_eq!(list.get(from), tokens.get(from).copied());
            }
        }
    }
}
