use std::collections::VecDeque;
use std::ops::Range;

use crate::html::script_tokens::Token;

pub struct TokenList {
    before_the_cursor: Vec<Token>,
    from_the_cursor: VecDeque<Token>,
}

impl TokenList {
    pub fn from_tokens(tokens: Vec<Token>) -> Self {
        Self {
            before_the_cursor: Vec::new(),
            from_the_cursor: tokens.into(),
        }
    }

    pub fn into_tokens(mut self) -> Vec<Token> {
        self.before_the_cursor.extend(self.from_the_cursor);
        self.before_the_cursor
    }

    pub fn len(&self) -> usize {
        self.before_the_cursor
            .len()
            .saturating_add(self.from_the_cursor.len())
    }

    pub fn get(&self, index: usize) -> Option<&Token> {
        match index.checked_sub(self.before_the_cursor.len()) {
            None => self.before_the_cursor.get(index),
            Some(from_the_cursor) => self.from_the_cursor.get(from_the_cursor),
        }
    }

    pub fn replace(&mut self, range: Range<usize>, tokens: Vec<Token>) {
        self.cut(range);
        for token in tokens.into_iter().rev() {
            self.from_the_cursor.push_front(token);
        }
    }

    pub fn remove_and_append(&mut self, range: Range<usize>, tokens: Vec<Token>) {
        self.cut(range);
        self.from_the_cursor.extend(tokens);
    }

    fn cut(&mut self, range: Range<usize>) {
        self.move_the_cursor_to(range.start);
        let cut = range
            .end
            .saturating_sub(range.start)
            .min(self.from_the_cursor.len());
        self.from_the_cursor.drain(..cut);
    }

    fn move_the_cursor_to(&mut self, index: usize) {
        while self.before_the_cursor.len() < index {
            let Some(token) = self.from_the_cursor.pop_front() else {
                return;
            };
            self.before_the_cursor.push(token);
        }
        while self.before_the_cursor.len() > index {
            let Some(token) = self.before_the_cursor.pop() else {
                return;
            };
            self.from_the_cursor.push_front(token);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(bytes: &[u8]) -> TokenList {
        TokenList::from_tokens(bytes.iter().map(|&byte| Token::Punctuation(byte)).collect())
    }

    fn bytes(list: TokenList) -> Vec<u8> {
        list.into_tokens()
            .into_iter()
            .map(|token| match token {
                Token::Punctuation(byte) => byte,
                _ => b'?',
            })
            .collect()
    }

    #[test]
    fn replacing_and_appending_keep_every_other_token_in_order() {
        let mut tokens = list(b"abcdef");
        tokens.replace(
            1..3,
            vec![
                Token::Punctuation(b'x'),
                Token::Punctuation(b'y'),
                Token::Punctuation(b'z'),
            ],
        );
        assert_eq!(tokens.get(4), Some(&Token::Punctuation(b'd')));
        tokens.replace(0..1, Vec::new());
        tokens.remove_and_append(3..4, vec![Token::Punctuation(b'q')]);
        assert_eq!(bytes(tokens), b"xyzefq".to_vec());
    }
}
