use std::fmt::Write as _;

#[must_use]
pub fn terminal_safe(text: &str) -> String {
    text.chars().fold(String::new(), |mut escaped, character| {
        if acted_on_by_a_terminal(character) {
            let _ = write!(escaped, "\\u{{{:x}}}", u32::from(character));
        } else {
            escaped.push(character);
        }
        escaped
    })
}

#[must_use]
pub fn acted_on_by_a_terminal(character: char) -> bool {
    character.is_control()
        || matches!(
            character,
            '\u{061c}'
                | '\u{200e}'
                | '\u{200f}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2066}'..='\u{2069}'
        )
}

#[cfg(test)]
mod tests {
    use super::{acted_on_by_a_terminal, terminal_safe};

    const HOSTILE: &str = "a\nb\u{1b}[31m\u{202e}\u{9b}\u{7f}\u{2028}\u{2029}\u{2067}\"c";

    #[test]
    fn text_made_terminal_safe_carries_no_character_a_terminal_acts_on() {
        let safe = terminal_safe(HOSTILE);
        assert!(!safe.chars().any(acted_on_by_a_terminal), "{safe}");
        assert_eq!(
            safe,
            "a\\u{a}b\\u{1b}[31m\\u{202e}\\u{9b}\\u{7f}\\u{2028}\\u{2029}\\u{2067}\"c"
        );
    }

    #[test]
    fn text_a_terminal_only_shows_is_kept_as_it_is() {
        let plain = "debar-compiler: daily.cvd line 7: an ünusual name ✓";
        assert_eq!(terminal_safe(plain), plain);
    }
}
