pub fn is_a_reference_with_a_fragment(text: &[u8]) -> bool {
    let has_a_fragment = text.contains(&b'#');
    has_a_fragment
        && (behind_a_scheme(text).is_some_and(is_valid) || is_valid_without_a_scheme(text))
}

fn behind_a_scheme(text: &[u8]) -> Option<&[u8]> {
    let colon = text.iter().position(|byte| *byte == b':')?;
    let (scheme, rest) = text.split_at_checked(colon)?;
    let is_a_scheme = scheme.first().is_some_and(u8::is_ascii_alphabetic)
        && scheme
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'));
    is_a_scheme.then(|| rest.get(1..)).flatten()
}

fn is_valid_without_a_scheme(text: &[u8]) -> bool {
    let first_part = text
        .iter()
        .take_while(|byte| !matches!(byte, b'/' | b'?' | b'#'));
    !first_part.into_iter().any(|byte| *byte == b':') && is_valid(text)
}

fn is_valid(text: &[u8]) -> bool {
    let path = match text.strip_prefix(b"//") {
        Some(authority) => match behind_an_authority(authority) {
            Some(path) if matches!(path.first(), None | Some(b'/' | b'?' | b'#')) => path,
            _ => return false,
        },
        None => text,
    };
    let mut rest = behind(path, |byte| byte == b'/');
    if let Some(query) = rest.strip_prefix(b"?") {
        rest = behind(query, |byte| matches!(byte, b'/' | b'?'));
    }
    if let Some(fragment) = rest.strip_prefix(b"#") {
        rest = behind(fragment, |byte| matches!(byte, b'/' | b'?' | b'[' | b']'));
    }
    rest.is_empty()
}

fn behind_an_authority(authority: &[u8]) -> Option<&[u8]> {
    let host = behind_a_name(authority, |byte| byte == b':')
        .strip_prefix(b"@")
        .unwrap_or(authority);
    let port = if host.first() == Some(&b'[') {
        let end = host.iter().position(|byte| *byte == b']')?;
        host.get(end.saturating_add(1)..)?
    } else {
        behind_a_name(host, |_| false)
    };
    let Some(port) = port.strip_prefix(b":") else {
        return Some(port);
    };
    let digits = port.iter().take_while(|byte| byte.is_ascii_digit()).count();
    let (number, rest) = port.split_at_checked(digits)?;
    let number = std::str::from_utf8(number).ok()?;
    number.parse::<i32>().ok().map(|_| rest)
}

fn behind(text: &[u8], also: impl Fn(u8) -> bool) -> &[u8] {
    behind_a_name(text, |byte| matches!(byte, b':' | b'@') || also(byte))
}

fn behind_a_name(mut text: &[u8], also: impl Fn(u8) -> bool) -> &[u8] {
    loop {
        text = match text {
            [b'%', first, second, rest @ ..]
                if first.is_ascii_hexdigit() && second.is_ascii_hexdigit() =>
            {
                rest
            }
            [byte, rest @ ..] if may_stand_in_a_name(*byte) || also(*byte) => rest,
            _ => return text,
        };
    }
}

const fn may_stand_in_a_name(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'-' | b'.'
                | b'_'
                | b'~'
                | b'!'
                | b'$'
                | b'&'
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b'\''
        )
}
