const LONGEST_WITHOUT_CONTENT: usize = 64;

pub fn is_long_enough_to_hold_content(kept: &[u8]) -> bool {
    kept.iter()
        .skip(LONGEST_WITHOUT_CONTENT)
        .any(|byte| *byte != 0)
}
