use crate::html::script_normaliser::{Script, UNESCAPE};
use crate::html::script_token_list::TokenList;

const HELD_TO_READ_A_DECODED_BYTE: u64 = 6;
const HELD_BESIDE_ITS_TOKENS_FOR_A_DECODED_BYTE: u64 = 3;

impl Script {
    pub fn most_held_to_its_end(&self) -> u64 {
        [
            self.most_held_with(&self.tokens),
            widened(self.tokeniser.token_text_read()).saturating_mul(2),
            widened(self.open_parentheses).saturating_mul(2),
            self.most_held_by_unescaped_text(),
        ]
        .into_iter()
        .fold(0, u64::saturating_add)
    }

    pub fn most_held_with(&self, tokens: &TokenList) -> u64 {
        self.text
            .held()
            .saturating_add(self.scopes.most_held_to_number(self.text.distinct_names()))
            .saturating_add(tokens.most_held_in_order())
            .saturating_add(widened(self.tokeniser.token_text_held()))
    }

    pub fn most_decoded_within_its_memory(&self, tokens: &TokenList) -> usize {
        self.most_held.map_or(usize::MAX, |most_held| {
            let room = most_held.saturating_sub(self.most_held_with(tokens));
            usize::try_from(room / HELD_TO_READ_A_DECODED_BYTE)
                .unwrap_or(usize::MAX)
                .saturating_add(1)
        })
    }

    fn most_held_by_unescaped_text(&self) -> u64 {
        if self.text.holds_the_name(UNESCAPE) {
            self.text.held().saturating_mul(2)
        } else {
            0
        }
    }
}

pub fn most_held_to_read(decoded: &[u8]) -> u64 {
    widened(decoded.len()).saturating_mul(HELD_TO_READ_A_DECODED_BYTE)
}

pub fn held_reading(decoded: &[u8]) -> u64 {
    widened(decoded.len()).saturating_mul(HELD_BESIDE_ITS_TOKENS_FOR_A_DECODED_BYTE)
}

pub fn held_by<T>(capacity: usize) -> u64 {
    widened(capacity).saturating_mul(widened(size_of::<T>()))
}

pub fn widened(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
}
