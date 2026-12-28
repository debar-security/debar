use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::ops::Range;

use debar_matching::PageStep;

use crate::html::growing::pushed;
use crate::html::script_memory::{held_by, widened};
use crate::html::script_token_search::{BlockHolds, TokenSearch};
use crate::html::script_tokeniser::{KEYWORDS_FROM_THE_SHORTEST, Keyword, OPERATORS, Operator};
use crate::html::script_tokens::{NameId, ScopeId, TextRef, Token};
use crate::html::view_work::ViewWork;

const TOKENS_IN_A_BLOCK: usize = 512;
const TOKENS_LEFT_OPEN: usize = 2;
const TOKENS_SHIFTED_AT_THE_COST_OF_A_VISIT: usize = 8;
const TOKENS_OPEN_BEFORE_A_SPLIT: usize = 1024;

const FIRST_OPERATOR: u8 = 0x80;
const FIRST_KEYWORD: u8 = 0xa7;
const VAR: u8 = 0xe0;
const FUNCTION_END: u8 = 0xe1;
const FUNCTION: u8 = 0xe2;
const NAME: u8 = 0xe3;
const MEMBER_NAME_NEXT_IN_THE_TEXT: u8 = 0xe4;
const MEMBER_NAME: u8 = 0xe5;
const STRING_NEXT_IN_THE_TEXT: u8 = 0xe6;
const STRING: u8 = 0xe7;
const INTEGER: u8 = 0xe8;
const FLOAT: u8 = 0xe9;

const _: () = assert!(OPERATORS.len() == 39 && KEYWORDS_FROM_THE_SHORTEST.len() == 57);

const CONTINUED: u8 = 0x80;
const SEVEN_BITS: u64 = 0x7f;

struct Block {
    count: u32,
    encoded: Box<[u8]>,
    holds: BlockHolds,
}

struct Encoder {
    encoded: Vec<u8>,
    text_ends_at: u32,
}

impl Encoder {
    fn number(&mut self, mut number: u64) {
        while number > SEVEN_BITS {
            self.encoded
                .push(u8::try_from(number & SEVEN_BITS).unwrap_or(0) | CONTINUED);
            number >>= 7;
        }
        self.encoded.push(u8::try_from(number).unwrap_or(0));
    }

    fn text(&mut self, text: TextRef, next_in_the_text: u8, anywhere: u8) {
        if text.start == self.text_ends_at {
            self.encoded.push(next_in_the_text);
        } else {
            self.encoded.push(anywhere);
            self.number(u64::from(text.start));
        }
        self.number(u64::from(text.length));
        self.text_ends_at = text.end();
    }

    fn token(&mut self, token: Token) {
        match token {
            Token::Punctuation(byte) => self.encoded.push(byte),
            Token::Operator(operator) => {
                self.encoded.push(FIRST_OPERATOR.saturating_add(operator.0));
            }
            Token::Keyword(keyword) => self.encoded.push(FIRST_KEYWORD.saturating_add(keyword.0)),
            Token::Var => self.encoded.push(VAR),
            Token::FunctionEnd => self.encoded.push(FUNCTION_END),
            Token::Function(scope) => {
                self.encoded.push(FUNCTION);
                self.number(u64::from(scope.0));
            }
            Token::Name(name) => {
                self.encoded.push(NAME);
                self.number(u64::from(name.0));
            }
            Token::MemberName(text) => {
                self.text(text, MEMBER_NAME_NEXT_IN_THE_TEXT, MEMBER_NAME);
            }
            Token::String(text) => self.text(text, STRING_NEXT_IN_THE_TEXT, STRING),
            Token::Integer(value) => {
                self.encoded.push(INTEGER);
                self.number(value.cast_unsigned());
            }
            Token::Float(value) => {
                self.encoded.push(FLOAT);
                self.encoded
                    .extend_from_slice(&value.to_bits().to_le_bytes());
            }
        }
    }
}

struct Decoder<'b> {
    encoded: &'b [u8],
    text_ends_at: u32,
}

impl Decoder<'_> {
    fn byte(&mut self) -> u8 {
        match self.encoded.split_first() {
            Some((&byte, rest)) => {
                self.encoded = rest;
                byte
            }
            None => 0,
        }
    }

    fn number(&mut self) -> u64 {
        let mut number = 0u64;
        let mut shift = 0u32;
        loop {
            let byte = self.byte();
            number |= (u64::from(byte) & SEVEN_BITS)
                .checked_shl(shift)
                .unwrap_or(0);
            shift = shift.saturating_add(7);
            if byte & CONTINUED == 0 {
                return number;
            }
        }
    }

    fn short_number(&mut self) -> u32 {
        u32::try_from(self.number()).unwrap_or(u32::MAX)
    }

    fn text(&mut self, start: Option<u32>) -> TextRef {
        let text = TextRef {
            start: start.unwrap_or(self.text_ends_at),
            length: self.short_number(),
        };
        self.text_ends_at = text.end();
        text
    }

    fn token(&mut self) -> Token {
        match self.byte() {
            VAR => Token::Var,
            FUNCTION_END => Token::FunctionEnd,
            FUNCTION => Token::Function(ScopeId(self.short_number())),
            NAME => Token::Name(NameId(self.short_number())),
            MEMBER_NAME_NEXT_IN_THE_TEXT => Token::MemberName(self.text(None)),
            MEMBER_NAME => {
                let start = self.short_number();
                Token::MemberName(self.text(Some(start)))
            }
            STRING_NEXT_IN_THE_TEXT => Token::String(self.text(None)),
            STRING => {
                let start = self.short_number();
                Token::String(self.text(Some(start)))
            }
            INTEGER => Token::Integer(self.number().cast_signed()),
            FLOAT => {
                let bits: [u8; 8] = std::array::from_fn(|_| self.byte());
                Token::Float(f64::from_bits(u64::from_le_bytes(bits)))
            }
            byte if byte < FIRST_OPERATOR => Token::Punctuation(byte),
            byte if byte < FIRST_KEYWORD => {
                Token::Operator(Operator(byte.saturating_sub(FIRST_OPERATOR)))
            }
            byte => Token::Keyword(Keyword(byte.saturating_sub(FIRST_KEYWORD))),
        }
    }
}

impl Block {
    fn of(tokens: &[Token], work: &ViewWork) -> Self {
        work.take(PageStep::ScriptTokenVisited, tokens.len());
        let mut encoder = Encoder {
            encoded: Vec::with_capacity(tokens.len().saturating_mul(4)),
            text_ends_at: 0,
        };
        for token in tokens {
            encoder.token(*token);
        }
        Self {
            count: u32::try_from(tokens.len()).unwrap_or(u32::MAX),
            encoded: encoder.encoded.into_boxed_slice(),
            holds: BlockHolds::of(tokens),
        }
    }

    fn len(&self) -> usize {
        usize::try_from(self.count).unwrap_or(usize::MAX)
    }

    fn decoded(&self, work: &ViewWork) -> Vec<Token> {
        work.take(PageStep::ScriptTokenVisited, self.len());
        let mut decoder = Decoder {
            encoded: &self.encoded,
            text_ends_at: 0,
        };
        (0..self.count).map(|_| decoder.token()).collect()
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Place {
    block: usize,
    first_token: usize,
}

#[derive(Default)]
struct LookedAt {
    at: Place,
    tokens: Vec<Token>,
}

pub struct TokenList {
    before: Vec<Block>,
    tokens_before: usize,
    open: Vec<Token>,
    after: VecDeque<Block>,
    tokens_after: usize,
    last: Vec<Token>,
    encoded_bytes: usize,
    looked_from: Cell<Place>,
    looked_at: RefCell<LookedAt>,
    work: ViewWork,
}

impl Place {
    fn after(self, block: &Block) -> Self {
        Self {
            block: self.block.saturating_add(1),
            first_token: self.first_token.saturating_add(block.len()),
        }
    }
}

impl TokenList {
    pub fn new(work: ViewWork) -> Self {
        Self {
            before: Vec::new(),
            tokens_before: 0,
            open: Vec::new(),
            after: VecDeque::new(),
            tokens_after: 0,
            last: Vec::new(),
            encoded_bytes: 0,
            looked_from: Cell::default(),
            looked_at: RefCell::default(),
            work,
        }
    }

    pub fn most_held_in_order(&self) -> u64 {
        widened(self.encoded_bytes)
            .saturating_add(held_by::<[Block; 3]>(self.before.capacity()))
            .saturating_add(held_by::<[Block; 3]>(self.after.capacity()))
            .saturating_add(held_by::<Token>(self.open.capacity()))
            .saturating_add(held_by::<Token>(self.last.capacity()))
    }

    pub fn len(&self) -> usize {
        self.end_of_the_open()
            .saturating_add(self.tokens_after)
            .saturating_add(self.last.len())
    }

    pub fn push(&mut self, token: Token) {
        self.work.take(PageStep::ScriptTokenVisited, 1);
        if self.last.len() >= TOKENS_IN_A_BLOCK.saturating_add(TOKENS_LEFT_OPEN) {
            let block = Block::of(
                self.last.get(..TOKENS_IN_A_BLOCK).unwrap_or_default(),
                &self.work,
            );
            self.last.drain(..TOKENS_IN_A_BLOCK);
            self.tokens_after = self.tokens_after.saturating_add(block.len());
            self.encoded_bytes = self.encoded_bytes.saturating_add(block.encoded.len());
            self.after.push_back(block);
        }
        self.last.push(token);
    }

    pub fn last_two(&self) -> Option<[Token; 2]> {
        self.last.last_chunk().copied()
    }

    pub fn replace_the_last_two(&mut self, token: Token) {
        self.last.pop();
        if let Some(last) = self.last.last_mut() {
            *last = token;
        }
    }

    pub fn get(&self, index: usize) -> Option<Token> {
        self.work.take(PageStep::ScriptTokenLookedUp, 1);
        if self.work.ran_out() {
            return None;
        }
        let Some(from_the_open) = index.checked_sub(self.tokens_before) else {
            return self.get_before(index);
        };
        if let Some(token) = self.open.get(from_the_open) {
            return Some(*token);
        }
        let from_the_after = index.checked_sub(self.end_of_the_open())?;
        match from_the_after.checked_sub(self.tokens_after) {
            Some(from_the_last) => self.last.get(from_the_last).copied(),
            None => self.get_after(from_the_after),
        }
    }

    pub fn visit_every(&self, visit: &mut impl FnMut(Token)) {
        let mut visit_all = |tokens: &[Token]| tokens.iter().for_each(|&token| visit(token));
        for block in &self.before {
            visit_all(&block.decoded(&self.work));
        }
        visit_all(&self.open);
        for block in &self.after {
            visit_all(&block.decoded(&self.work));
        }
        visit_all(&self.last);
        self.work.take(
            PageStep::ScriptTokenVisited,
            self.open.len().saturating_add(self.last.len()),
        );
    }

    pub fn open_around(&mut self, index: usize) {
        if index < self.tokens_before || index >= self.end_of_the_open() {
            self.open_at(index);
        }
    }

    pub fn find(&self, from: usize, search: &mut impl TokenSearch) -> Option<usize> {
        if let Some(found) = self.find_among(&self.open, self.tokens_before, from, search) {
            return Some(found);
        }
        let after_the_open = self.end_of_the_open();
        let mut place = self.place_of(from.saturating_sub(after_the_open));
        while let Some(block) = self.after.get(place.block) {
            if self.work.ran_out() {
                return None;
            }
            self.work.take(PageStep::ScriptBlockPassed, 1);
            let first = after_the_open.saturating_add(place.first_token);
            if from > first || !search.passes_over(&block.holds) {
                self.look_at(place, block);
                let looked_at = self.looked_at.borrow();
                if let Some(found) = self.find_among(&looked_at.tokens, first, from, search) {
                    self.looked_from.set(place);
                    return Some(found);
                }
            }
            place = place.after(block);
        }
        let first = after_the_open.saturating_add(self.tokens_after);
        self.find_among(&self.last, first, from, search)
    }

    fn place_of(&self, from_the_after: usize) -> Place {
        let mut place = self.looked_from.get();
        if from_the_after < place.first_token / 2 {
            place = Place::default();
        }
        while from_the_after < place.first_token {
            self.work.take(PageStep::ScriptBlockPassed, 1);
            place.block = place.block.saturating_sub(1);
            let block = self.after.get(place.block).map_or(0, Block::len);
            place.first_token = place.first_token.saturating_sub(block);
        }
        while let Some(block) = self.after.get(place.block)
            && from_the_after >= place.first_token.saturating_add(block.len())
        {
            self.work.take(PageStep::ScriptBlockPassed, 1);
            place = place.after(block);
        }
        self.looked_from.set(place);
        place
    }

    fn find_among(
        &self,
        tokens: &[Token],
        first: usize,
        from: usize,
        search: &mut impl TokenSearch,
    ) -> Option<usize> {
        let start = from.saturating_sub(first);
        let searched = tokens.get(start..)?;
        let found = searched.iter().position(|&token| search.ends_at(token));
        let visited = found.map_or(searched.len(), |found| found.saturating_add(1));
        self.work.take(PageStep::ScriptTokenVisited, visited);
        found.map(|found| first.saturating_add(start).saturating_add(found))
    }

    fn look_at(&self, at: Place, block: &Block) {
        let mut looked_at = self.looked_at.borrow_mut();
        if looked_at.at != at || looked_at.tokens.is_empty() {
            *looked_at = LookedAt {
                at,
                tokens: block.decoded(&self.work),
            };
        }
    }

    pub fn replace(&mut self, range: Range<usize>, tokens: Self) {
        self.cut(range.clone());
        self.insert_at(range.start, tokens);
    }

    pub fn remove_and_append(&mut self, range: Range<usize>, tokens: Self) {
        self.cut(range);
        for token in tokens.into_tokens() {
            self.push(token);
        }
    }

    pub fn into_tokens(self) -> TokensInOrder {
        let mut blocks = VecDeque::from(self.before);
        blocks.push_back(Block::of(&self.open, &self.work));
        blocks.extend(self.after);
        TokensInOrder {
            blocks,
            decoded: Vec::new().into_iter(),
            last: self.last.into_iter(),
            work: self.work,
        }
    }

    const fn end_of_the_open(&self) -> usize {
        self.tokens_before.saturating_add(self.open.len())
    }

    fn get_before(&self, index: usize) -> Option<Token> {
        let mut first = self.tokens_before;
        for block in self.before.iter().rev() {
            self.work.take(PageStep::ScriptTokenVisited, 1);
            first = first.saturating_sub(block.len());
            if first <= index {
                return block
                    .decoded(&self.work)
                    .get(index.saturating_sub(first))
                    .copied();
            }
        }
        None
    }

    fn get_after(&self, index: usize) -> Option<Token> {
        let place = self.place_of(index);
        self.look_at(place, self.after.get(place.block)?);
        let within = index.saturating_sub(place.first_token);
        self.looked_at.borrow().tokens.get(within).copied()
    }

    fn put_before(&mut self, block: Block) {
        self.work.take(PageStep::ScriptTokenVisited, 1);
        if block.count > 0 {
            self.tokens_before = self.tokens_before.saturating_add(block.len());
            self.encoded_bytes = self.encoded_bytes.saturating_add(block.encoded.len());
            pushed(&mut self.before, block);
        }
    }

    fn put_after(&mut self, block: Block) {
        self.work.take(PageStep::ScriptTokenVisited, 1);
        if block.count > 0 {
            self.tokens_after = self.tokens_after.saturating_add(block.len());
            self.encoded_bytes = self.encoded_bytes.saturating_add(block.encoded.len());
            self.after.push_front(block);
        }
    }

    fn taken_from_after(&mut self) -> Option<Block> {
        let block = self.after.pop_front()?;
        self.tokens_after = self.tokens_after.saturating_sub(block.len());
        self.encoded_bytes = self.encoded_bytes.saturating_sub(block.encoded.len());
        Some(block)
    }

    fn open_at(&mut self, index: usize) {
        self.looked_from.set(Place::default());
        *self.looked_at.get_mut() = LookedAt::default();
        if index < self.tokens_before {
            let open = Block::of(&std::mem::take(&mut self.open), &self.work);
            self.put_after(open);
            while index < self.tokens_before
                && let Some(block) = self.before.pop()
            {
                self.tokens_before = self.tokens_before.saturating_sub(block.len());
                self.encoded_bytes = self.encoded_bytes.saturating_sub(block.encoded.len());
                self.put_after(block);
            }
        }
        while index > self.end_of_the_open() {
            let open = Block::of(&std::mem::take(&mut self.open), &self.work);
            self.put_before(open);
            match self.taken_from_after() {
                Some(block) if index >= self.tokens_before.saturating_add(block.len()) => {
                    self.put_before(block);
                }
                Some(block) => self.open = block.decoded(&self.work),
                None if self.last.is_empty() => return,
                None => self.open = std::mem::take(&mut self.last),
            }
        }
    }

    fn open_the_next(&mut self) -> bool {
        if let Some(block) = self.taken_from_after() {
            self.open.extend(block.decoded(&self.work));
            return true;
        }
        self.open.append(&mut self.last);
        !self.open.is_empty()
    }

    fn cut(&mut self, range: Range<usize>) {
        self.open_at(range.start);
        self.pack_the_open_before(range.start);
        let start = range.start.saturating_sub(self.tokens_before);
        let mut left = range.end.saturating_sub(range.start);
        loop {
            self.pay_for_shifting_the_open();
            let cut = left.min(self.open.len().saturating_sub(start));
            self.open.drain(start..start.saturating_add(cut));
            left = left.saturating_sub(cut);
            if left == 0 || (self.after.is_empty() && self.last.is_empty()) {
                return;
            }
            self.open_the_next();
        }
    }

    fn pack_the_open_before(&mut self, index: usize) {
        let passed = index.saturating_sub(self.tokens_before);
        if passed < TOKENS_IN_A_BLOCK {
            return;
        }
        self.pay_for_shifting_the_open();
        let kept = self.open.split_off(passed.min(self.open.len()));
        let packed = Block::of(&std::mem::replace(&mut self.open, kept), &self.work);
        self.put_before(packed);
    }

    fn pay_for_shifting_the_open(&self) {
        let shifted = self.open.len() / TOKENS_SHIFTED_AT_THE_COST_OF_A_VISIT;
        self.work
            .take(PageStep::ScriptTokenVisited, shifted.saturating_add(1));
    }

    fn insert_at(&mut self, index: usize, tokens: Self) {
        let start = index.saturating_sub(self.tokens_before);
        if tokens.after.is_empty() && self.open.len() < TOKENS_OPEN_BEFORE_A_SPLIT {
            self.pay_for_shifting_the_open();
            self.open.splice(start..start, tokens.last);
            return;
        }
        let rest = self.open.split_off(start.min(self.open.len()));
        let open = Block::of(&std::mem::take(&mut self.open), &self.work);
        self.put_before(open);
        self.put_after(Block::of(&rest, &self.work));
        self.put_after(Block::of(&tokens.last, &self.work));
        for block in tokens.after.into_iter().rev() {
            self.put_after(block);
        }
    }
}

pub struct TokensInOrder {
    blocks: VecDeque<Block>,
    decoded: std::vec::IntoIter<Token>,
    last: std::vec::IntoIter<Token>,
    work: ViewWork,
}

impl Iterator for TokensInOrder {
    type Item = Token;

    fn next(&mut self) -> Option<Token> {
        self.work.take(PageStep::ScriptTokenVisited, 1);
        if self.work.ran_out() {
            return None;
        }
        loop {
            if let Some(token) = self.decoded.next() {
                return Some(token);
            }
            match self.blocks.pop_front() {
                Some(block) => self.decoded = block.decoded(&self.work).into_iter(),
                None => return self.last.next(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use debar_matching::WorkMeter;

    use super::*;

    fn list(tokens: impl IntoIterator<Item = Token>) -> TokenList {
        let mut list = TokenList::new(ViewWork::charged_to(WorkMeter::unlimited()));
        for token in tokens {
            list.push(token);
        }
        list
    }

    fn numbered(range: Range<i64>) -> impl Iterator<Item = Token> {
        range.map(Token::Integer)
    }

    #[test]
    fn every_kind_of_token_is_read_back_as_it_was_pushed() {
        let text = |start, length| TextRef { start, length };
        let kinds = [
            Token::Name(NameId(0)),
            Token::Name(NameId(u32::MAX)),
            Token::MemberName(text(0, 3)),
            Token::String(text(3, 200)),
            Token::String(text(203, 0)),
            Token::MemberName(text(9, 1)),
            Token::String(text(u32::MAX, 0)),
            Token::Integer(0),
            Token::Integer(i64::MIN),
            Token::Integer(i64::MAX),
            Token::Float(1.5e300),
            Token::Keyword(Keyword(0)),
            Token::Keyword(Keyword(56)),
            Token::Var,
            Token::Function(ScopeId(70_000)),
            Token::FunctionEnd,
            Token::Punctuation(b'{'),
            Token::Operator(Operator(0)),
            Token::Operator(Operator(38)),
        ];
        let many = kinds.iter().copied().cycle().take(5_000);

        let list = list(many.clone());

        assert_eq!(list.len(), 5_000);
        for (index, token) in many.clone().enumerate() {
            assert_eq!(list.get(index), Some(token), "token {index}");
        }
        assert_eq!(list.get(5_000), None);
        assert!(list.into_tokens().eq(many));
    }

    #[test]
    fn replacing_and_appending_anywhere_keeps_every_other_token_in_order() {
        const SIZES: [i64; 4] = [0, 3, 600, 2_000];
        let mut expected: Vec<Token> = numbered(0..6_000).collect();
        let mut changed = list(numbered(0..6_000));
        let mut next = 10_000i64;
        for step in 0..400usize {
            let start = step.saturating_mul(2_741) % expected.len();
            let cut = SIZES
                .get(step % 3)
                .and_then(|size| usize::try_from(*size).ok())
                .unwrap_or(0);
            let end = start.saturating_add(cut).min(expected.len());
            let added = SIZES.get(step.wrapping_mul(7) % 4).copied().unwrap_or(0);
            let fresh = next..next.saturating_add(added);
            next = fresh.end;
            if step % 5 == 0 {
                expected.drain(start..end);
                expected.extend(numbered(fresh.clone()));
                changed.remove_and_append(start..end, list(numbered(fresh)));
            } else {
                expected.splice(start..end, numbered(fresh.clone()));
                changed.replace(start..end, list(numbered(fresh)));
            }
            assert_eq!(changed.len(), expected.len(), "step {step}");
            for index in [0, start, start.saturating_add(700), expected.len() / 2] {
                assert_eq!(
                    changed.get(index),
                    expected.get(index).copied(),
                    "step {step}, token {index}"
                );
            }
        }
        for opened in [0, expected.len() / 2, expected.len()] {
            changed.open_around(opened);
            let mut visited = Vec::new();
            changed.visit_every(&mut |token| visited.push(token));
            assert!(visited == expected, "opened around token {opened}");
        }
        assert!(changed.into_tokens().eq(expected));
    }
}
