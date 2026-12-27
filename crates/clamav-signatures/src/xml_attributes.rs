pub struct Attributes<'t> {
    pub unread: &'t str,
}

impl<'t> Iterator for Attributes<'t> {
    type Item = (&'t str, &'t str);

    fn next(&mut self) -> Option<Self::Item> {
        let (name, rest) = name_at_the_start_of(self.unread.trim_start_matches(is_space));
        if name.is_empty() {
            return None;
        }
        let rest = rest.trim_start_matches(is_space).strip_prefix('=')?;
        let rest = rest.trim_start_matches(is_space);
        let quote = rest
            .chars()
            .next()
            .filter(|quote| matches!(quote, '"' | '\''))?;
        let quoted = rest.strip_prefix(quote)?;
        let (value, from_the_end) = quoted.split_at_checked(quoted.find([quote, '<'])?)?;
        self.unread = from_the_end.strip_prefix(quote)?;
        Some((name, value))
    }
}

pub fn name_at_the_start_of(text: &str) -> (&str, &str) {
    let end = text
        .find(|character| {
            is_space(character) || matches!(character, '/' | '>' | '=' | '<' | '"' | '\'')
        })
        .unwrap_or(text.len());
    text.split_at_checked(end).unwrap_or((text, ""))
}

pub const fn is_space(character: char) -> bool {
    matches!(character, ' ' | '\t' | '\n' | '\r')
}
