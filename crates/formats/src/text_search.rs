use memchr::memmem;

pub fn field<'t>(text: &'t [u8], wanted: usize, delimiters: &[u8]) -> Option<&'t [u8]> {
    let mut at = 0usize;
    let mut counted = 0usize;
    while counted != wanted {
        let byte = *text.get(at)?;
        if delimiters.contains(&byte) {
            counted = counted.saturating_add(1);
            while text
                .get(at.saturating_add(1))
                .is_some_and(|next| delimiters.contains(next))
            {
                at = at.saturating_add(1);
            }
        }
        at = at.saturating_add(1);
    }
    text.get(at)?;
    let rest = text.get(at..).unwrap_or_default();
    let length = rest
        .iter()
        .position(|byte| delimiters.contains(byte))
        .unwrap_or(rest.len());
    if length == 0 {
        return None;
    }
    rest.get(..length)
}

pub fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.len() > haystack.len() {
        return None;
    }
    memmem::find(haystack, needle)
}

pub fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    find(haystack, needle).is_some()
}

pub fn starts_with_ignoring_case(text: &[u8], prefix: &[u8]) -> bool {
    text.get(..prefix.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields_are_split_on_runs_of_delimiters_and_the_first_starts_at_the_first_byte() {
        assert_eq!(field(b"a;;b; c", 1, b";"), Some(b"b".as_slice()));
        assert_eq!(field(b"a;;b; c", 2, b";"), Some(b" c".as_slice()));
        assert_eq!(field(b";a", 0, b";"), None);
        assert_eq!(field(b"a", 1, b";"), None);
    }
}
