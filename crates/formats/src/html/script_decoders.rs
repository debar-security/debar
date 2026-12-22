use std::ops::Range;

use crate::html::script_escapes::unescaped;
use crate::html::script_normaliser::Script;
use crate::html::script_token_list::TokenList;
use crate::html::script_tokens::{ScriptText, Token};

const TOKENS_AFTER_A_PACKED_FUNCTION: usize = 13;
const PACKED_PARAMETERS: [&[u8]; 3] = [b"p", b"a", b"c"];
const DECODING_CALLS: [&[u8]; 2] = [EVAL, SHIFTED_CALL];
const EVAL: &[u8] = b"eval";
const SHIFTED_CALL: &[u8] = b"dF";
const PACKED_ARGUMENTS: usize = 6;
const PACKED_WORD_SEPARATOR: u8 = b'|';
const DIGIT_SHIFT_BASE: u8 = b'0';

enum Placement {
    Replacing,
    Appending,
}

struct Replacement {
    tokens: Range<usize>,
    decoded: Vec<u8>,
    placement: Placement,
}

impl Script {
    pub fn decode(&mut self) {
        if !self.may_hold_a_call_to_decode() {
            return;
        }
        let mut tokens = std::mem::take(&mut self.tokens);
        let mut at = 0usize;
        while at < tokens.len() {
            let reading = Reading {
                tokens: &tokens,
                text: &self.text,
                most_decoded: self.most_decoded(),
            };
            let replacement = match tokens.get(at) {
                Some(Token::Function(_) | Token::FunctionEnd)
                    if at.saturating_add(TOKENS_AFTER_A_PACKED_FUNCTION) < tokens.len() =>
                {
                    at = at.saturating_add(1);
                    let name = match tokens.get(at) {
                        Some(Token::Name(name)) => {
                            at = at.saturating_add(1);
                            Some(self.text.name_text(name))
                        }
                        _ => None,
                    };
                    reading.packed_function_at(at, name)
                }
                Some(Token::Name(name)) => match self.text.name_text(name) {
                    SHIFTED_CALL => reading.shifted_call_at(at),
                    EVAL => reading.evaluated_call_at(at),
                    _ => None,
                },
                _ => None,
            };
            if let Some(replacement) = replacement {
                self.apply(&mut tokens, replacement);
                tokens.open_if_behind(at);
            }
            match tokens.get(at) {
                Some(Token::Function(scope)) => self.current = scope,
                Some(Token::FunctionEnd) => {
                    if let Some(parent) = self.scopes.parent(self.current) {
                        self.current = parent;
                    }
                }
                _ => {}
            }
            at = at.saturating_add(1);
        }
        self.tokens = tokens;
    }

    fn may_hold_a_call_to_decode(&self) -> bool {
        let holds = |name: &&[u8]| self.text.holds_the_name(name);
        DECODING_CALLS.iter().any(holds) || PACKED_PARAMETERS.iter().all(holds)
    }

    fn most_decoded(&self) -> usize {
        self.decoding_allowance
            .and_then(|allowance| usize::try_from(allowance).ok())
            .map_or(usize::MAX, |allowance| allowance.saturating_add(1))
    }

    fn apply(&mut self, tokens: &mut TokenList, replacement: Replacement) {
        let Replacement {
            tokens: range,
            decoded,
            placement,
        } = replacement;
        let mut end = range.end.min(tokens.len());
        if tokens
            .get(end)
            .is_some_and(|token| token.is_punctuation(b';'))
        {
            end = end.saturating_add(1);
        }
        let decoded = self.within_the_decoding_allowance(decoded);
        let mut fresh = TokenList::default();
        self.tokenise(&decoded, &mut fresh);
        let start = range.start.min(end);
        match placement {
            Placement::Replacing => tokens.replace(start..end, fresh),
            Placement::Appending => tokens.remove_and_append(start..end, fresh),
        }
    }
}

impl Script {
    fn within_the_decoding_allowance(&mut self, mut decoded: Vec<u8>) -> Vec<u8> {
        let Some(left) = self.decoding_allowance else {
            return decoded;
        };
        let kept = usize::try_from(left)
            .unwrap_or(usize::MAX)
            .min(decoded.len());
        if kept < decoded.len() {
            self.cut_by_the_decoding_allowance = true;
        }
        decoded.truncate(kept);
        self.decoding_allowance =
            Some(left.saturating_sub(u64::try_from(kept).unwrap_or(u64::MAX)));
        decoded
    }
}

struct Reading<'s> {
    tokens: &'s TokenList,
    text: &'s ScriptText,
    most_decoded: usize,
}

impl<'s> Reading<'s> {
    fn opens_a_call(&self, at: usize) -> bool {
        at.saturating_add(2) < self.tokens.len()
            && self
                .tokens
                .get(at.saturating_add(1))
                .is_some_and(|token| token.is_punctuation(b'('))
    }

    fn string_at(&self, at: usize) -> Option<&'s [u8]> {
        match self.tokens.get(at)? {
            Token::String(text) => Some(self.text.text(text)),
            _ => None,
        }
    }

    fn evaluated_call_at(&self, at: usize) -> Option<Replacement> {
        if !self.opens_a_call(at) {
            return None;
        }
        let evaluated = self.string_at(at.checked_add(2)?)?;
        let end = at.checked_add(4)?;
        if !self.tokens.get(end.checked_sub(1)?)?.is_punctuation(b')') {
            return None;
        }
        Some(Replacement {
            tokens: at..end,
            decoded: evaluated
                .get(..evaluated.len().min(self.most_decoded))
                .unwrap_or_default()
                .to_vec(),
            placement: Placement::Replacing,
        })
    }

    fn shifted_call_at(&self, at: usize) -> Option<Replacement> {
        if !self.opens_a_call(at) {
            return None;
        }
        let encoded = self.string_at(at.checked_add(2)?)?;
        let end = at.checked_add(4)?;
        self.tokens.get(end.checked_sub(1)?)?;
        let (&shift_digit, shifted) = encoded.split_last()?;
        let shift = shift_digit.wrapping_sub(DIGIT_SHIFT_BASE);
        let unshifted: Vec<u8> = unescaped(shifted)
            .into_iter()
            .map(|byte| byte.wrapping_sub(shift))
            .take_while(|&byte| byte != 0)
            .collect();
        Some(Replacement {
            tokens: at..end,
            decoded: unescaped(&unshifted),
            placement: Placement::Appending,
        })
    }

    fn packed_function_at(&self, at: usize, name: Option<&[u8]>) -> Option<Replacement> {
        if !self.has_packed_parameters_at(at) {
            return None;
        }
        let function_end = self.end_of_the_function_from(at)?;
        let calls = match name {
            None => {
                let opening = (function_end..self.tokens.len()).find(|&index| {
                    self.tokens
                        .get(index)
                        .is_some_and(|token| token.is_punctuation(b'('))
                })?;
                self.packed_arguments_from(opening.saturating_add(1))
                    .into_iter()
                    .collect::<Vec<_>>()
            }
            Some(name) => self.named_packed_calls_from(function_end, name),
        };
        let first = calls.first()?;
        let last = calls.last()?;
        let mut decoded = Vec::new();
        for call in &calls {
            self.unpack_into(call, &mut decoded);
        }
        let after_the_arguments = last.last_argument.saturating_add(1);
        let trailing = if self.tokens_are(after_the_arguments, b"[])") {
            3
        } else {
            1
        };
        Some(Replacement {
            tokens: first.first_argument..after_the_arguments.saturating_add(trailing),
            decoded,
            placement: Placement::Replacing,
        })
    }

    fn has_packed_parameters_at(&self, at: usize) -> bool {
        (0..7).all(|index| {
            let Some(token) = self.tokens.get(at.saturating_add(index)) else {
                return false;
            };
            match index {
                0 => token.is_punctuation(b'('),
                _ if index % 2 == 0 => token.is_punctuation(b','),
                _ => match (token, PACKED_PARAMETERS.get(index / 2)) {
                    (Token::Name(name), Some(expected)) => self.text.name_text(name) == *expected,
                    _ => false,
                },
            }
        })
    }

    fn end_of_the_function_from(&self, at: usize) -> Option<usize> {
        let mut open = 1usize;
        for index in at..self.tokens.len() {
            match self.tokens.get(index) {
                Some(Token::Function(_)) => open = open.saturating_add(1),
                Some(Token::FunctionEnd) => {
                    open = open.saturating_sub(1);
                    if open == 0 {
                        return Some(index);
                    }
                }
                _ => {}
            }
        }
        None
    }

    fn named_packed_calls_from(&self, from: usize, name: &[u8]) -> Vec<PackedCall> {
        let mut calls = Vec::new();
        let mut at = from;
        while self.tokens.len().saturating_sub(at) >= 3 {
            let is_a_call = matches!(self.tokens.get(at), Some(Token::Name(id)) if self.text.name_text(id) == name)
                && self
                    .tokens
                    .get(at.saturating_add(1))
                    .is_some_and(|token| token.is_punctuation(b'('));
            if is_a_call && let Some(call) = self.packed_arguments_from(at.saturating_add(2)) {
                at = call.closing.saturating_add(2);
                calls.push(call);
                continue;
            }
            at = at.saturating_add(1);
        }
        calls
    }

    fn packed_arguments_from(&self, mut at: usize) -> Option<PackedCall> {
        let mut arguments = [0usize; PACKED_ARGUMENTS];
        let mut closing = at;
        for (index, argument) in arguments.iter_mut().enumerate() {
            if at >= self.tokens.len() {
                return None;
            }
            *argument = at;
            let separator = if index.saturating_add(1) < PACKED_ARGUMENTS {
                b','
            } else {
                b')'
            };
            closing = (at..self.tokens.len()).find(|&index| {
                self.tokens
                    .get(index)
                    .is_some_and(|token| token.is_punctuation(separator))
            })?;
            at = closing.saturating_add(1);
        }
        let [first_argument, .., last_argument] = arguments;
        Some(PackedCall {
            arguments,
            first_argument,
            last_argument,
            closing,
        })
    }

    fn tokens_are(&self, at: usize, punctuation: &[u8]) -> bool {
        punctuation.iter().enumerate().all(|(offset, &byte)| {
            self.tokens
                .get(at.saturating_add(offset))
                .is_some_and(|token| token.is_punctuation(byte))
        })
    }

    fn unpack_into(&self, call: &PackedCall, decoded: &mut Vec<u8>) {
        let [packed, radix, _, words, _, _] = call.arguments;
        let Some(packed) = self.token_text(packed) else {
            return;
        };
        let Some(words) = self.string_at(words) else {
            return;
        };
        let radix = match self.tokens.get(radix) {
            Some(Token::Integer(value)) => value,
            _ => -1,
        };
        let words: Vec<&[u8]> = words.split(|&byte| byte == PACKED_WORD_SEPARATOR).collect();
        let [first, second, third, fourth, ..] = radix.to_le_bytes();
        let radix = u32::from_le_bytes([first, second, third, fourth]);
        let mut at = 0usize;
        while decoded.len() < self.most_decoded
            && let Some(&byte) = packed.get(at)
        {
            if byte.is_ascii_alphanumeric() {
                let run = packed
                    .get(at..)
                    .unwrap_or_default()
                    .iter()
                    .take_while(|byte| byte.is_ascii_alphanumeric())
                    .count();
                let word = packed.get(at..at.saturating_add(run)).unwrap_or_default();
                let value = word.iter().fold(0u32, |value, &digit| {
                    value.wrapping_mul(radix).wrapping_add(digit_value(digit))
                });
                match usize::try_from(value)
                    .ok()
                    .and_then(|index| words.get(index))
                {
                    Some(replacement) if !replacement.is_empty() => {
                        self.extend_decoded(decoded, replacement);
                    }
                    _ => self.extend_decoded(decoded, word),
                }
                at = at.saturating_add(run);
                continue;
            }
            let quote_follows = matches!(packed.get(at.saturating_add(1)), Some(b'\'' | b'"'));
            if !(byte == b'\\' && quote_follows) {
                decoded.push(byte);
            }
            at = at.saturating_add(1);
        }
    }

    fn extend_decoded(&self, decoded: &mut Vec<u8>, more: &[u8]) {
        let kept = more
            .len()
            .min(self.most_decoded.saturating_sub(decoded.len()));
        decoded.extend_from_slice(more.get(..kept).unwrap_or_default());
    }

    fn token_text(&self, at: usize) -> Option<&'s [u8]> {
        match self.tokens.get(at)? {
            Token::Name(name) => Some(self.text.name_text(name)),
            Token::MemberName(text) | Token::String(text) => Some(self.text.text(text)),
            Token::Keyword(keyword) => Some(keyword.text()),
            Token::Operator(operator) => Some(operator.text()),
            Token::Var => Some(b"var"),
            Token::Function(_) => Some(b"function"),
            Token::Integer(_) | Token::Float(_) | Token::FunctionEnd | Token::Punctuation(_) => {
                None
            }
        }
    }
}

struct PackedCall {
    arguments: [usize; PACKED_ARGUMENTS],
    first_argument: usize,
    last_argument: usize,
    closing: usize,
}

fn digit_value(digit: u8) -> u32 {
    let (base, first_value) = match digit {
        b'0'..=b'9' => (b'0', 0u8),
        b'a'..=b'z' => (b'a', 10),
        b'A'..=b'Z' => (b'A', 36),
        _ => return 0,
    };
    u32::from(digit.wrapping_sub(base).wrapping_add(first_value))
}
