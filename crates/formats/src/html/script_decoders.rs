use std::ops::Range;

use debar_matching::PageStep;

use crate::html::script_escapes::Unescaping;
use crate::html::script_memory::{held_reading, most_held_to_read, widened};
use crate::html::script_normaliser::Script;
use crate::html::script_token_list::TokenList;
use crate::html::script_token_search::{EndOfTheFunction, OpeningOfACall, Separator};
use crate::html::script_tokens::{NameId, ScriptText, Token};
use crate::html::script_writer::{most_to_write_the_tags, to_write};
use crate::html::view_work::{MostToWrite, ViewWork};

const TOKENS_AFTER_A_PACKED_FUNCTION: usize = 13;
const PACKED_PARAMETERS: [&[u8]; 3] = [b"p", b"a", b"c"];
const DECODING_CALLS: [&[u8]; 2] = [EVAL, SHIFTED_CALL];
const EVAL: &[u8] = b"eval";
const SHIFTED_CALL: &[u8] = b"dF";
const PACKED_ARGUMENTS: usize = 6;
const PACKED_WORD_SEPARATOR: u8 = b'|';
const DIGIT_SHIFT_BASE: u8 = b'0';
const PACKED_WORDS_BLOCK_BYTES: usize = 256;
const DECODED_BYTES_CHARGED_AT_ONCE: usize = 4 * 1024;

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
        if self.work.unpacking_was_stopped() {
            return;
        }
        let work = self.work.clone();
        work.while_unpacking(|| self.unpack_every_call());
    }

    fn unpack_every_call(&mut self) {
        let mut tokens = self.taken_tokens();
        let mut at = 0usize;
        let mut most_decoded = self.most_decoded(&tokens);
        while let Some(token) = tokens.get(at) {
            let read_at = at;
            if matches!(token, Token::Function(_) | Token::FunctionEnd) {
                tokens.open_around(at);
            }
            let reading = Reading {
                tokens: &tokens,
                text: &self.text,
                most_decoded,
                work: &self.work,
            };
            let replacement = match token {
                Token::Function(_) | Token::FunctionEnd
                    if at.saturating_add(TOKENS_AFTER_A_PACKED_FUNCTION) < tokens.len() =>
                {
                    at = at.saturating_add(1);
                    let name = match tokens.get(at) {
                        Some(Token::Name(name)) => {
                            at = at.saturating_add(1);
                            Some(name)
                        }
                        _ => None,
                    };
                    reading.packed_function_at(at, name)
                }
                Token::Name(name) => match self.text.name_text(name) {
                    SHIFTED_CALL => reading.shifted_call_at(at),
                    EVAL => reading.evaluated_call_at(at),
                    _ => None,
                },
                _ => None,
            };
            if self.work.ran_out() {
                break;
            }
            let still_there = replacement.is_none() && at == read_at;
            if let Some(replacement) = replacement {
                self.apply(&mut tokens, replacement);
                if self.left_out_for_its_memory {
                    return;
                }
                if self.work.ran_out() {
                    break;
                }
                tokens.open_around(at);
                most_decoded = self.most_decoded(&tokens);
            }
            let passed = if still_there {
                Some(token)
            } else {
                tokens.get(at)
            };
            match passed {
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

    pub fn may_hold_a_call_to_decode(&self) -> bool {
        let holds = |name: &&[u8]| self.text.holds_the_name(name);
        DECODING_CALLS.iter().any(holds) || PACKED_PARAMETERS.iter().all(holds)
    }

    fn most_decoded(&self, tokens: &TokenList) -> usize {
        self.decoding_allowance
            .and_then(|allowance| usize::try_from(allowance).ok())
            .map_or(usize::MAX, |allowance| allowance.saturating_add(1))
            .min(self.most_decoded_within_its_memory(tokens))
    }

    fn apply(&mut self, tokens: &mut TokenList, replacement: Replacement) {
        let Replacement {
            tokens: range,
            decoded,
            placement,
        } = replacement;
        let held = self.most_held_with(tokens);
        self.leave_out_if_past_its_memory(held.saturating_add(most_held_to_read(&decoded)));
        if self.left_out_for_its_memory {
            return;
        }
        let mut end = range.end.min(tokens.len());
        if tokens
            .get(end)
            .is_some_and(|token| token.is_punctuation(b';'))
        {
            end = end.saturating_add(1);
        }
        let decoded = self.within_the_decoding_allowance(decoded);
        let declared = self.scopes.declared_so_far();
        let to_number_a_name = self.scopes.most_to_number_a_name();
        let held_beside = tokens
            .most_held_in_order()
            .saturating_add(held_reading(&decoded));
        let start = range.start.min(end);
        let mut share = self.work.share_moving_from(
            (start..end)
                .map_while(|at| tokens.get(at))
                .map(|token| to_write(token, &self.text, &self.scopes)),
        );
        let fresh = self.tokenise_unpacked(&decoded, held_beside, &mut share);
        if self.left_out_for_its_memory {
            return;
        }
        share.cover_what_is_declared(self.scopes.declared_so_far().since(declared));
        let more_for_a_name = self.scopes.most_to_number_a_name().beyond(to_number_a_name);
        share.cover_beside_its_tokens(
            more_for_a_name.for_every_one_of(widened(tokens.len().saturating_add(fresh.len()))),
        );
        if self.work.ran_out() {
            self.scopes.forget_what_was_declared_since(declared);
            return;
        }
        share.give_back_what_the_replaced_text_still_has();
        match placement {
            Placement::Replacing => tokens.replace(start..end, fresh),
            Placement::Appending => tokens.remove_and_append(start..end, fresh),
        }
    }
}

impl Script {
    pub fn most_to_write_its_own_tokens(&self) -> MostToWrite {
        let mut most = most_to_write_the_tags().and_what_is_declared(self.scopes.declared_so_far());
        self.tokens.visit_every(&mut |token| {
            most = most.and(to_write(token, &self.text, &self.scopes));
        });
        most
    }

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
    work: &'s ViewWork,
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
        let decoded = evaluated
            .get(..evaluated.len().min(self.most_decoded))
            .unwrap_or_default();
        self.work.take(PageStep::ScriptByteDecoded, decoded.len());
        if self.work.ran_out() {
            return None;
        }
        Some(Replacement {
            tokens: at..end,
            decoded: decoded.to_vec(),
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
        self.work.take(PageStep::ScriptByteDecoded, encoded.len());
        if self.work.ran_out() {
            return None;
        }
        let (&shift_digit, shifted) = encoded.split_last()?;
        let shift = shift_digit.wrapping_sub(DIGIT_SHIFT_BASE);
        let unshifted = Unescaping::new(shifted.iter().copied())
            .map(|byte| byte.wrapping_sub(shift))
            .take_while(|&byte| byte != 0);
        let decoded = Unescaping::new(unshifted).take(self.most_decoded);
        Some(Replacement {
            tokens: at..end,
            decoded: decoded.collect(),
            placement: Placement::Appending,
        })
    }

    fn packed_function_at(&self, at: usize, name: Option<NameId>) -> Option<Replacement> {
        if !self.has_packed_parameters_at(at) {
            return None;
        }
        let function_end = self.tokens.find(at, &mut EndOfTheFunction::entered())?;
        let mut unpacked = Unpacked::default();
        match name {
            None => {
                let opening = self
                    .tokens
                    .find(function_end, &mut Separator::OpeningParenthesis)?;
                if let Some(call) = self.packed_arguments_from(opening.saturating_add(1)) {
                    self.unpack(&call, &mut unpacked);
                }
            }
            Some(name) => self.unpack_the_calls_of(name, function_end, &mut unpacked),
        }
        let (first_argument, last_argument) = unpacked.arguments?;
        let after_the_arguments = last_argument.saturating_add(1);
        let trailing = if self.tokens_are(after_the_arguments, b"[])") {
            3
        } else {
            1
        };
        Some(Replacement {
            tokens: first_argument..after_the_arguments.saturating_add(trailing),
            decoded: unpacked.decoded,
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

    fn unpack_the_calls_of(&self, name: NameId, from: usize, unpacked: &mut Unpacked) {
        let mut at = from;
        while let Some(opening) = self.tokens.find(at, &mut OpeningOfACall::of(name))
            && let Some(call) = self.packed_arguments_from(opening.saturating_add(1))
        {
            at = call.closing.saturating_add(2);
            self.unpack(&call, unpacked);
        }
    }

    fn unpack(&self, call: &PackedCall, unpacked: &mut Unpacked) {
        let first_argument = unpacked
            .arguments
            .map_or(call.first_argument, |(first_argument, _)| first_argument);
        unpacked.arguments = Some((first_argument, call.last_argument));
        self.unpack_into(call, &mut unpacked.decoded);
    }

    fn packed_arguments_from(&self, mut at: usize) -> Option<PackedCall> {
        let mut arguments = [0usize; PACKED_ARGUMENTS];
        let mut closing = at;
        for (index, argument) in arguments.iter_mut().enumerate() {
            if at >= self.tokens.len() {
                return None;
            }
            *argument = at;
            let mut separator = if index.saturating_add(1) < PACKED_ARGUMENTS {
                Separator::Comma
            } else {
                Separator::ClosingParenthesis
            };
            closing = self.tokens.find(at, &mut separator)?;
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
        let words = PackedWords::of(words, self.work);
        let [first, second, third, fourth, ..] = radix.to_le_bytes();
        let radix = u32::from_le_bytes([first, second, third, fourth]);
        let mut at = 0usize;
        let mut charged = decoded.len();
        while decoded.len() < self.most_decoded
            && let Some(&byte) = packed.get(at)
        {
            if decoded.len().saturating_sub(charged) >= DECODED_BYTES_CHARGED_AT_ONCE {
                self.charge_the_decoded(decoded, &mut charged);
                if self.work.ran_out() {
                    return;
                }
            }
            if byte.is_ascii_alphanumeric() {
                let run = packed
                    .get(at..)
                    .unwrap_or_default()
                    .iter()
                    .take_while(|byte| byte.is_ascii_alphanumeric())
                    .count();
                let word = packed.get(at..at.saturating_add(run)).unwrap_or_default();
                self.work.take(PageStep::PackedWordLookedUp, 1);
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
        self.charge_the_decoded(decoded, &mut charged);
    }

    fn charge_the_decoded(&self, decoded: &[u8], charged: &mut usize) {
        self.work.take(
            PageStep::ScriptByteDecoded,
            decoded.len().saturating_sub(*charged),
        );
        *charged = decoded.len();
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

#[derive(Default)]
struct Unpacked {
    arguments: Option<(usize, usize)>,
    decoded: Vec<u8>,
}

struct PackedWords<'t> {
    text: &'t [u8],
    separators_before_each_block: Vec<u32>,
    work: &'t ViewWork,
}

impl<'t> PackedWords<'t> {
    fn of(text: &'t [u8], work: &'t ViewWork) -> Self {
        work.take(PageStep::PackedWordByteSearched, text.len());
        let blocks = text.chunks(PACKED_WORDS_BLOCK_BYTES);
        let mut separators_before_each_block = Vec::with_capacity(blocks.len());
        let mut separators = 0u32;
        for block in blocks {
            separators_before_each_block.push(separators);
            let within = memchr::memchr_iter(PACKED_WORD_SEPARATOR, block).count();
            separators = separators.saturating_add(u32::try_from(within).unwrap_or(u32::MAX));
        }
        Self {
            text,
            separators_before_each_block,
            work,
        }
    }

    fn get(&self, index: usize) -> Option<&'t [u8]> {
        let start = match index.checked_sub(1) {
            Some(separator) => self.after_the_separator(separator)?,
            None => 0,
        };
        let rest = self.text.get(start..)?;
        let length = memchr::memchr(PACKED_WORD_SEPARATOR, rest).unwrap_or(rest.len());
        rest.get(..length)
    }

    fn after_the_separator(&self, index: usize) -> Option<usize> {
        let index = u32::try_from(index).ok()?;
        let block = self
            .separators_before_each_block
            .partition_point(|&before| before <= index)
            .checked_sub(1)?;
        let before = *self.separators_before_each_block.get(block)?;
        let within = usize::try_from(index.saturating_sub(before)).ok()?;
        self.work.take(
            PageStep::PackedWordPassed,
            within.min(PACKED_WORDS_BLOCK_BYTES),
        );
        let start = block.saturating_mul(PACKED_WORDS_BLOCK_BYTES);
        let from_the_block = self.text.get(start..)?;
        let mut separators = memchr::memchr_iter(PACKED_WORD_SEPARATOR, from_the_block);
        let at = separators.nth(within)?;
        Some(start.saturating_add(at).saturating_add(1))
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

#[cfg(test)]
mod tests {
    use debar_matching::WorkMeter;

    use super::*;

    #[test]
    fn packed_words_are_found_as_splitting_at_every_separator_finds_them() {
        let long = "word|".repeat(500);
        let separators = "|".repeat(1_000);
        let uneven = format!("{}|b||{}|", "a".repeat(700), "c".repeat(256));
        let work = ViewWork::charged_to(WorkMeter::unlimited());
        for text in ["", "|", "a", "a|b||c", &long, &separators, &uneven] {
            let split: Vec<&[u8]> = text
                .as_bytes()
                .split(|&byte| byte == PACKED_WORD_SEPARATOR)
                .collect();
            let words = PackedWords::of(text.as_bytes(), &work);
            for (index, word) in split.iter().enumerate() {
                assert_eq!(words.get(index), Some(*word), "word {index} of {text:?}");
            }
            assert_eq!(words.get(split.len()), None, "past the end of {text:?}");
        }
    }
}
