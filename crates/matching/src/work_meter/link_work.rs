use super::instructions::all_of;

const INSTRUCTIONS_FOR_A_LINK_CHECKED: u64 = 22_000;
const INSTRUCTIONS_FOR_A_LINK_EXPRESSION_TRIED: u64 = 4_500;
const INSTRUCTIONS_FOR_A_LINK_BYTE_CLEANED: u64 = 20;
const INSTRUCTIONS_FOR_A_LINK_BYTE_SEARCHED: u64 = 14;
const INSTRUCTIONS_FOR_A_LINK_BYTE_DIGESTED: u64 = 30;
const INSTRUCTIONS_FOR_A_LINK_RULE_READ: u64 = 1_400;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkWork {
    RulesRead {
        rules: u64,
    },
    Checked {
        bytes_cleaned: u64,
        expressions_tried: u64,
        bytes_searched: u64,
        bytes_digested: u64,
    },
}

impl LinkWork {
    pub(super) fn instructions(self) -> u64 {
        match self {
            Self::RulesRead { rules } => rules.saturating_mul(INSTRUCTIONS_FOR_A_LINK_RULE_READ),
            Self::Checked {
                bytes_cleaned,
                expressions_tried,
                bytes_searched,
                bytes_digested,
            } => all_of(&[
                (bytes_cleaned, INSTRUCTIONS_FOR_A_LINK_BYTE_CLEANED),
                (expressions_tried, INSTRUCTIONS_FOR_A_LINK_EXPRESSION_TRIED),
                (bytes_searched, INSTRUCTIONS_FOR_A_LINK_BYTE_SEARCHED),
                (bytes_digested, INSTRUCTIONS_FOR_A_LINK_BYTE_DIGESTED),
                (1, INSTRUCTIONS_FOR_A_LINK_CHECKED),
            ]),
        }
    }
}
