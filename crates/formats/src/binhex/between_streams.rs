use debar_platform::input::InputError;

use crate::little_endian::read_within;
use crate::module::ObjectWindow;
use crate::object::Object;

pub const NOTICE: &[u8] = b"(This file must be converted with BinHex 4.0)";
const NOTICE_STARTS_WITH: u8 = b'(';
const LOOKED_AT_AT_ONCE: u64 = 4096;
const LOOKED_AT_FOR_A_UNIT: u64 = 8;
const UNITS_FOR_A_PIECE: u64 = 8;

#[derive(Debug, Default)]
pub struct NoticeLookedFor {
    matched: usize,
}

impl NoticeLookedFor {
    pub fn ends_with(&mut self, byte: u8) -> bool {
        self.matched = if NOTICE.get(self.matched) == Some(&byte) {
            self.matched.saturating_add(1)
        } else {
            usize::from(byte == NOTICE_STARTS_WITH)
        };
        let is_whole = self.matched == NOTICE.len();
        if is_whole {
            self.matched = 0;
        }
        is_whole
    }
}

fn is_blank(byte: u8) -> bool {
    byte.is_ascii_whitespace() || byte == 0
}

pub fn holds_only_blanks_and_notices(
    object: &Object<'_>,
    window: ObjectWindow,
) -> Result<bool, InputError> {
    let mut at = window.offset;
    while at < window.end() {
        let length = window.end().saturating_sub(at).min(LOOKED_AT_AT_ONCE);
        object.work().charge_within_the_budget(UNITS_FOR_A_PIECE)?;
        let piece = read_within(object, at, length)?.unwrap_or_default();
        let more_follows = at.saturating_add(length) < window.end();
        let mut left = piece.as_slice();
        loop {
            let blanks = left.iter().take_while(|byte| is_blank(**byte)).count();
            left = left.get(blanks..).unwrap_or_default();
            match left.strip_prefix(NOTICE) {
                Some(behind) => left = behind,
                None => break,
            }
        }
        let looked_at = piece.len().saturating_sub(left.len());
        let looked_at = u64::try_from(looked_at).unwrap_or(u64::MAX);
        object
            .work()
            .charge_within_the_budget(looked_at.div_ceil(LOOKED_AT_FOR_A_UNIT))?;
        let a_notice_may_go_on = more_follows && looked_at > 0 && NOTICE.starts_with(left);
        if !left.is_empty() && !a_notice_may_go_on {
            return Ok(false);
        }
        at = at.saturating_add(looked_at);
    }
    Ok(true)
}
