use crate::html::script_normaliser::Script;
use crate::html::script_scopes::Scopes;
use crate::html::script_tokens::{ScriptText, Token};

const TOKEN_BYTES: u64 = 16;
const LISTS_OF_TOKENS_WHILE_READING: u64 = 3;
const LISTS_OF_TOKENS_WHILE_DECODING: u64 = 4;
const LISTS_OF_TOKENS_WHILE_WRITING: u64 = 2;
const WRITTEN_BYTES_SET_ASIDE_FOR_A_TOKEN: u64 = 4;
const LONGEST_NUMBERED_NAME: u64 = 11;
const COPIES_OF_THE_WRITTEN_SCRIPT: u64 = 5;
const HELD_FOR_A_USE_OF_A_NAME: u64 = 40;
const HELD_FOR_A_DISTINCT_NAME: u64 = 224;
const HELD_FOR_A_NAME_IN_A_SCOPE: u64 = 64;
const HELD_FOR_A_SCOPE: u64 = 448;

const _: () = assert!(size_of::<Token>() == 16);

#[derive(Debug, Clone, Copy, Default)]
pub struct ScriptSizes {
    pub bytes_read: u64,
    pub uses_of_names: u64,
}

impl Script {
    pub fn most_held_to_its_end(&self) -> u64 {
        self.most_held_with(
            LISTS_OF_TOKENS_WHILE_READING.saturating_mul(TOKEN_BYTES),
            self.token_count(),
        )
    }

    pub fn most_held_decoding(&self, tokens: usize) -> u64 {
        self.most_held_with(
            LISTS_OF_TOKENS_WHILE_DECODING.saturating_mul(TOKEN_BYTES),
            widened(tokens),
        )
    }

    fn token_count(&self) -> u64 {
        widened(self.tokens.len())
    }

    fn most_held_with(&self, before_writing: u64, tokens: u64) -> u64 {
        let ScriptSizes {
            bytes_read,
            uses_of_names,
        } = self.sizes;
        let written =
            bytes_read.saturating_add(uses_of_names.saturating_mul(LONGEST_NUMBERED_NAME));
        let writing = tokens
            .saturating_mul(
                LISTS_OF_TOKENS_WHILE_WRITING
                    .saturating_mul(TOKEN_BYTES)
                    .saturating_add(WRITTEN_BYTES_SET_ASIDE_FOR_A_TOKEN),
            )
            .saturating_add(written.saturating_mul(COPIES_OF_THE_WRITTEN_SCRIPT))
            .saturating_add(uses_of_names.saturating_mul(HELD_FOR_A_USE_OF_A_NAME));
        tokens
            .saturating_mul(before_writing)
            .max(writing)
            .saturating_add(held_by_the_text(&self.text))
            .saturating_add(held_by_the_scopes(&self.scopes))
    }
}

fn held_by_the_text(text: &ScriptText) -> u64 {
    widened(text.bytes_held()).saturating_add(
        widened(text.distinct_names())
            .saturating_mul(HELD_FOR_A_DISTINCT_NAME)
            .saturating_add(widened(text.bytes_of_names())),
    )
}

fn held_by_the_scopes(scopes: &Scopes) -> u64 {
    widened(scopes.count())
        .saturating_mul(HELD_FOR_A_SCOPE)
        .saturating_add(widened(scopes.names_listed()).saturating_mul(HELD_FOR_A_NAME_IN_A_SCOPE))
}

fn widened(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
}
