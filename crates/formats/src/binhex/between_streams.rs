use debar_platform::input::InputError;

use crate::little_endian::read_within;
use crate::module::ObjectWindow;
use crate::object::Object;

pub const NOTICE: &[u8] = b"(This file must be converted with BinHex 4.0)";
const NOTICE_STARTS_WITH: u8 = b'(';
const LONGEST_BLANK: u64 = 4096;
const LOOKED_AT_FOR_A_UNIT: u64 = 8;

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

pub fn is_blank(object: &Object<'_>, window: ObjectWindow) -> Result<bool, InputError> {
    if window.length > LONGEST_BLANK {
        return Ok(false);
    }
    object
        .work()
        .charge_within_the_budget(window.length.div_ceil(LOOKED_AT_FOR_A_UNIT))?;
    let between = read_within(object, window.offset, window.length)?.unwrap_or_default();
    let between = between.trim_ascii();
    Ok(between
        .strip_suffix(NOTICE)
        .unwrap_or(between)
        .iter()
        .all(|byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n' | 0)))
}
