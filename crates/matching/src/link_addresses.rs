use debar_image::TopLevelDomains;

const SCHEMES: [&[u8]; 4] = [b"https:", b"http:", b"ftp:", b"mailto://"];
const AUTHORITY_MARK: &[u8] = b"//";
const SCHEME_AND_AUTHORITY: &[u8] = b"://";
const MAIL_SCHEME: &[u8] = b"mailto:";
const PRODUCTS_NAMED_LIKE_ADDRESSES: [&[u8]; 3] = [b".net", b"ado.net", b"asp.net"];
const ESCAPED_ANGLE_BRACKETS: [&[u8]; 2] = [b"&lt", b"&gt"];
const NULL_BYTE_ESCAPE: [u8; 2] = *b"00";
pub const NULL_BYTE_MARK: u8 = 1;
const SEVEN_BITS: u8 = 0x7f;
const SPACE: u8 = b' ';
const PASSES_BESIDE_ITS_ESCAPES: u64 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemesTaken {
    OnlyKnown,
    Any,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadAs {
    NoAddress,
    Address { length: usize },
}

pub fn read_as_an_address(
    text: &[u8],
    schemes: SchemesTaken,
    domains: Option<TopLevelDomains<'_>>,
) -> ReadAs {
    let ends_an_address = |name: &[u8]| domains.is_some_and(|domains| domains.end_an_address(name));
    let whole = ReadAs::Address { length: text.len() };
    let spaces = text.iter().take_while(|byte| **byte == SPACE).count();
    let address = text.get(spaces..).unwrap_or_default();
    let known = SCHEMES
        .iter()
        .find(|scheme| address.starts_with(scheme))
        .and_then(|scheme| scheme.len().checked_sub(1));
    if known.is_some_and(|colon| starts_at(address, colon.saturating_add(1), AUTHORITY_MARK)) {
        return whole;
    }
    let scheme_ends = match schemes {
        SchemesTaken::OnlyKnown => known,
        SchemesTaken::Any => position_of(address, b':'),
    };
    let after_the_scheme = scheme_ends
        .filter(|colon| is_a_scheme(address.get(..*colon).unwrap_or_default()))
        .map(|colon| after_slashes(address, colon.saturating_add(1)));
    let host_start = after_the_scheme.unwrap_or(0);
    let rest = address.get(host_start..).unwrap_or_default();
    let host = rest.split(|byte| *byte == b'/').next().unwrap_or_default();
    if after_the_scheme.is_none() && names_a_mailbox(host, &ends_an_address) {
        return ReadAs::NoAddress;
    }
    let mut last_domain_end = None;
    let mut label_start = 0usize;
    while let Some(length) = position_of(host.get(label_start..).unwrap_or_default(), b'.') {
        let label_end = label_start.saturating_add(length);
        let label = host.get(label_start..label_end).unwrap_or_default();
        if label.is_empty() || !label.iter().all(|byte| is_a_label_byte(*byte)) {
            return ReadAs::NoAddress;
        }
        if schemes == SchemesTaken::Any && ends_an_address(label) {
            last_domain_end = Some(label_end);
        }
        label_start = label_end.saturating_add(1);
    }
    if label_start == 0 {
        return ReadAs::NoAddress;
    }
    if ends_an_address(host.get(label_start..).unwrap_or_default()) {
        return whole;
    }
    match last_domain_end {
        Some(end) => ReadAs::Address {
            length: spaces.saturating_add(host_start).saturating_add(end),
        },
        None => ReadAs::NoAddress,
    }
}

fn after_slashes(address: &[u8], from: usize) -> usize {
    let slashes = address
        .get(from..)
        .unwrap_or_default()
        .iter()
        .take(AUTHORITY_MARK.len())
        .take_while(|byte| **byte == b'/')
        .count();
    from.saturating_add(slashes)
}

fn names_a_mailbox(host: &[u8], ends_an_address: &dyn Fn(&[u8]) -> bool) -> bool {
    let Some(at) = position_of(host, b'@') else {
        return false;
    };
    let user = host.get(..at).unwrap_or_default();
    let last_dot = user
        .iter()
        .rposition(|byte| *byte == b'.')
        .filter(|dot| *dot > 0);
    last_dot.is_none_or(|dot| !ends_an_address(user.get(dot.saturating_add(1)..).unwrap_or(b"")))
}

fn is_a_scheme(text: &[u8]) -> bool {
    match text.split_first() {
        Some((first, rest)) => {
            first.is_ascii_alphabetic()
                && rest
                    .iter()
                    .all(|byte| is_a_label_byte(*byte) && !matches!(byte, b'#' | b'+'))
        }
        None => false,
    }
}

const fn is_a_label_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'!'..=b'-' | b'@' | b'_')
}

pub fn opened_address(raw: &[u8], bytes_cleaned: &mut u64) -> Vec<u8> {
    let decoded = decoded_scheme_and_host(raw, bytes_cleaned);
    up_to_a_null_byte(without_each(decoded, &[SPACE]))
}

pub struct ShownAddress {
    pub text: Vec<u8>,
    pub before_its_spaces_went: Vec<u8>,
}

pub fn shown_address(raw: &[u8], bytes_cleaned: &mut u64) -> ShownAddress {
    let decoded = decoded_scheme_and_host(raw, bytes_cleaned);
    let before = without_spaces_around(&decoded).to_vec();
    let mut text = if before.first() == Some(&0) {
        before.clone()
    } else {
        without_each(before.clone(), &[SPACE])
    };
    let first = text.iter().position(u8::is_ascii_alphanumeric);
    let last = text.iter().rposition(u8::is_ascii_alphanumeric);
    match (first, last) {
        (Some(first), Some(last)) => {
            let keeps_a_slash = text.get(last.saturating_add(1)) == Some(&b'/');
            text.truncate(
                last.saturating_add(1)
                    .saturating_add(usize::from(keeps_a_slash)),
            );
            text.drain(..first);
        }
        _ => text.clear(),
    }
    ShownAddress {
        text,
        before_its_spaces_went: up_to_a_null_byte(before),
    }
}

pub fn count_cleaned(bytes_cleaned: &mut u64, bytes: usize, times: u64) {
    let cleaned = u64::try_from(bytes)
        .unwrap_or(u64::MAX)
        .saturating_mul(times);
    *bytes_cleaned = bytes_cleaned.saturating_add(cleaned);
}

fn decoded_scheme_and_host(raw: &[u8], bytes_cleaned: &mut u64) -> Vec<u8> {
    count_cleaned(bytes_cleaned, raw.len(), PASSES_BESIDE_ITS_ESCAPES);
    let printable: Vec<u8> = raw
        .iter()
        .map(|byte| (byte & SEVEN_BITS).max(SPACE))
        .collect();
    let spaces = printable.iter().take_while(|byte| **byte == SPACE).count();
    let from_its_first_byte = printable.get(spaces..).unwrap_or_default();
    if from_its_first_byte.len() < 2 {
        return Vec::new();
    }
    let mut text = without_spaces_around(from_its_first_byte).to_vec();
    if PRODUCTS_NAMED_LIKE_ADDRESSES
        .iter()
        .any(|product| text.starts_with(product))
    {
        return Vec::new();
    }
    for byte in &mut text {
        if *byte == b'\\' {
            *byte = b'/';
        }
    }
    let host_start = position_of(&text, b':').map_or(0, |colon| {
        let after = colon.saturating_add(1);
        let slashes = text
            .get(after..)
            .unwrap_or_default()
            .iter()
            .take_while(|byte| **byte == b'/')
            .count();
        after.saturating_add(slashes)
    });
    let host_length = host_length(text.get(host_start..).unwrap_or_default());
    text.truncate(host_start.saturating_add(host_length));
    if let Some(host) = text.get_mut(host_start..) {
        host.make_ascii_lowercase();
    }
    for byte in &mut text {
        if matches!(byte, b'<' | b'>' | b'"' | b';') {
            *byte = SPACE;
        }
    }
    for bracket in ESCAPED_ANGLE_BRACKETS {
        text = without_each(text, bracket);
    }
    decode_escapes(&mut text, bytes_cleaned);
    text
}

pub fn host_length(text: &[u8]) -> usize {
    text.iter().take_while(|byte| !ends_a_host(**byte)).count()
}

const fn ends_a_host(byte: u8) -> bool {
    matches!(byte, b':' | b'/' | b'?')
}

fn without_each(mut text: Vec<u8>, unwanted: &[u8]) -> Vec<u8> {
    if text.len() < 2 || text.len() < unwanted.len() {
        return text;
    }
    if text.starts_with(unwanted) {
        text.drain(..unwanted.len());
    }
    while text.len() > unwanted.len() && text.ends_with(unwanted) {
        text.truncate(text.len().saturating_sub(unwanted.len()));
    }
    let mut kept: Vec<u8> = Vec::with_capacity(text.len());
    let last = text.len().saturating_sub(1);
    let mut at = 0usize;
    while let Some(byte) = text.get(at) {
        let after = at.saturating_add(unwanted.len());
        if !kept.is_empty() && after <= last && starts_at(&text, at, unwanted) {
            at = after;
        } else {
            kept.push(*byte);
            at = at.saturating_add(1);
        }
    }
    kept
}

pub fn decode_escapes(text: &mut Vec<u8>, bytes_cleaned: &mut u64) {
    if text.len() < 3 {
        return;
    }
    if text.first() == Some(&b'%') {
        let decoded = escaped_byte(text.get(1..3).unwrap_or_default());
        text.drain(..2);
        if let Some(first) = text.first_mut() {
            *first = decoded;
        }
    }
    loop {
        count_cleaned(bytes_cleaned, text.len(), 1);
        if !decode_escapes_once(text) {
            break;
        }
    }
}

fn decode_escapes_once(text: &mut Vec<u8>) -> bool {
    let length = text.len();
    let mut made_an_escape = false;
    let mut written = 1usize;
    let mut at = 1usize;
    while at < length {
        let digits = text.get(at.saturating_add(1)..at.saturating_add(3));
        let escape = digits.filter(|digits| {
            at.saturating_add(3) < length
                && text.get(at) == Some(&b'%')
                && digits.iter().all(u8::is_ascii_hexdigit)
        });
        let (byte, taken) = match escape {
            Some(digits) => (escaped_byte(digits), 3),
            None => (text.get(at).copied().unwrap_or_default(), 1),
        };
        made_an_escape |= taken == 3 && byte == b'%';
        if let Some(slot) = text.get_mut(written) {
            *slot = byte;
        }
        written = written.saturating_add(1);
        at = at.saturating_add(taken);
    }
    text.truncate(written);
    made_an_escape
}

fn escaped_byte(digits: &[u8]) -> u8 {
    if digits == NULL_BYTE_ESCAPE {
        return NULL_BYTE_MARK;
    }
    digits.iter().fold(0u8, |value, digit| {
        let digit = char::from(*digit).to_digit(16).unwrap_or(0);
        value.wrapping_shl(4) | u8::try_from(digit).unwrap_or(0)
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressIs {
    WhereALinkGoes,
    Shown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Host {
    pub start: usize,
    pub name: Vec<u8>,
}

pub fn host_of(address: &[u8], is: AddressIs) -> Option<Host> {
    let after_the_scheme = match find(address, SCHEME_AND_AUTHORITY) {
        Some(mark) => mark.saturating_add(SCHEME_AND_AUTHORITY.len()),
        None if address.starts_with(MAIL_SCHEME) => match is {
            AddressIs::WhereALinkGoes => return None,
            AddressIs::Shown => MAIL_SCHEME.len(),
        },
        None => 0,
    };
    let (start, end) = host_after_the_user_names(address, after_the_scheme);
    let name = address.get(start..end).unwrap_or_default().to_vec();
    let skips_a_label = name.first() == Some(&b'.') || find(&name, b"..").is_some();
    if name.contains(&SPACE) || (is == AddressIs::WhereALinkGoes && skips_a_label) {
        return None;
    }
    Some(Host { start, name })
}

fn host_after_the_user_names(address: &[u8], from: usize) -> (usize, usize) {
    let next = |from: usize, is_wanted: fn(u8) -> bool| {
        let rest = address.get(from..).unwrap_or_default();
        rest.iter()
            .position(|byte| is_wanted(*byte))
            .map(|at| from.saturating_add(at))
    };
    let host_end = |from| next(from, ends_a_host).unwrap_or(address.len());
    let mut start = from;
    let mut end = host_end(start);
    while let Some(at) = next(start, |byte| byte == b'@') {
        if at > end && end > start {
            break;
        }
        start = at.saturating_add(1);
        if end < start {
            end = host_end(start);
        }
    }
    (start, end)
}

pub fn registered_domain<'h>(host: &'h [u8], domains: Option<TopLevelDomains<'_>>) -> &'h [u8] {
    let label_before = |dot: usize| {
        host.get(..dot)
            .and_then(|before| before.iter().rposition(|byte| *byte == b'.'))
    };
    let after = |dot: usize| host.get(dot.saturating_add(1)..).unwrap_or_default();
    let Some(mut dot) = host.iter().rposition(|byte| *byte == b'.') else {
        return host;
    };
    if domains.is_some_and(|domains| domains.belong_to_a_country(after(dot))) {
        let Some(previous) = label_before(dot) else {
            return host;
        };
        let second_level = host
            .get(previous.saturating_add(1)..dot)
            .unwrap_or_default();
        if !domains.is_some_and(|domains| domains.end_an_address(second_level)) {
            return after(previous);
        }
        dot = previous;
    }
    label_before(dot).map_or(host, after)
}

pub fn up_to_a_null_byte(mut text: Vec<u8>) -> Vec<u8> {
    if let Some(end) = position_of(&text, 0) {
        text.truncate(end);
    }
    text
}

fn without_spaces_around(text: &[u8]) -> &[u8] {
    let Some(first) = text.iter().position(|byte| *byte != SPACE) else {
        return &[];
    };
    let last = text.iter().rposition(|byte| *byte != SPACE);
    text.get(first..=last.unwrap_or(first)).unwrap_or_default()
}

pub fn position_of(text: &[u8], wanted: u8) -> Option<usize> {
    text.iter().position(|byte| *byte == wanted)
}

fn starts_at(text: &[u8], at: usize, wanted: &[u8]) -> bool {
    text.get(at..).is_some_and(|rest| rest.starts_with(wanted))
}

fn find(text: &[u8], wanted: &[u8]) -> Option<usize> {
    text.windows(wanted.len())
        .position(|window| window == wanted)
}
