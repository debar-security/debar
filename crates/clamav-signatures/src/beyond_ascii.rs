const FIRST: u32 = 0x1_0000;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct CharacterSet(pub u8);

impl CharacterSet {
    pub fn character(self, code: u16) -> char {
        let apart_from_other_sets = u32::from(self.0).wrapping_shl(16) | u32::from(code);
        char::from_u32(FIRST.saturating_add(apart_from_other_sets))
            .unwrap_or(char::REPLACEMENT_CHARACTER)
    }
}
