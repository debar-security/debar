use sha2::{Digest as _, Sha256};

use crate::link_addresses::{count_cleaned, decode_escapes, host_length, position_of};

const LONGEST_CANONICAL_ADDRESS: usize = 1024;
const PASSES_BESIDE_ITS_ESCAPES: u64 = 8;
const HOST_SUFFIXES_LISTED: usize = 4;
const PATH_FOLDERS_LISTED: usize = 4;
const HEXADECIMAL_DIGITS: &[u8; 16] = b"0123456789ABCDEF";
const BYTES_ESCAPED_IN_AN_ADDRESS: [u8; 2] = *b"%#";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalAddress {
    host: Vec<u8>,
    path: Vec<u8>,
}

impl CanonicalAddress {
    pub fn of(address: &[u8], bytes_cleaned: &mut u64) -> Option<Self> {
        let address = address.get(..LONGEST_CANONICAL_ADDRESS).unwrap_or(address);
        count_cleaned(bytes_cleaned, address.len(), PASSES_BESIDE_ITS_ESCAPES);
        let after_the_scheme = position_of(address, b':')?.saturating_add(1);
        let mut start = after_the_scheme.saturating_add(slashes_at(address, after_the_scheme));
        let rest = address.get(start..).unwrap_or_default();
        let host = rest.get(..host_length(rest)).unwrap_or_default();
        if let Some(at) = position_of(host, b'@') {
            start = start.saturating_add(at).saturating_add(1);
        }
        let mut text = address.get(start..).unwrap_or_default().to_vec();
        text.push(0);
        decode_escapes(&mut text, bytes_cleaned);
        text.pop();
        let host_start = slashes_at(&text, 0);
        let dots = text
            .get(host_start..)
            .unwrap_or_default()
            .iter()
            .take_while(|byte| **byte == b'.')
            .count();
        let host_start = host_start.saturating_add(dots);
        without_dot_folders(&mut text, host_start);
        let text = escaped(&text, start, host_start);
        let from_host = text.get(host_start..).unwrap_or_default();
        let length = host_length(from_host);
        let host = from_host.get(..length).unwrap_or_default();
        let path = from_host.get(length.saturating_add(1)..);
        Some(Self {
            host: host.to_ascii_lowercase(),
            path: path.unwrap_or_default().to_vec(),
        })
    }

    pub fn listed_forms(&self) -> Vec<([u8; 32], u64)> {
        let mut forms = Vec::new();
        for path in self.path_prefixes().into_iter().rev() {
            for host in self.host_suffixes() {
                let mut digest = Sha256::new();
                digest.update(host);
                digest.update(b"/");
                digest.update(path);
                let bytes = host.len().saturating_add(path.len());
                forms.push((
                    digest.finalize().into(),
                    u64::try_from(bytes).unwrap_or(u64::MAX),
                ));
            }
        }
        forms
    }

    fn host_suffixes(&self) -> Vec<&[u8]> {
        let mut suffixes = Vec::new();
        let mut before = position_of_the_last(&self.host, b'.').unwrap_or(0);
        while suffixes.len() < HOST_SUFFIXES_LISTED {
            let earlier = self.host.get(..before).unwrap_or_default();
            let Some(dot) = position_of_the_last(earlier, b'.') else {
                break;
            };
            suffixes.push(self.host.get(dot.saturating_add(1)..).unwrap_or_default());
            before = dot;
        }
        suffixes.push(&self.host);
        suffixes
    }

    fn path_prefixes(&self) -> Vec<&[u8]> {
        let path = self.path.as_slice();
        if path.is_empty() {
            return vec![path];
        }
        let mut prefixes = vec![path];
        if let Some(query) = position_of(path, b'?') {
            prefixes.push(path.get(..query).unwrap_or_default());
        }
        prefixes.push(&[]);
        let mut end = 0usize;
        let most = PATH_FOLDERS_LISTED.saturating_add(2);
        while prefixes.len() < most {
            let from = end.saturating_add(1);
            let Some(slash) = path.get(from..).and_then(|rest| position_of(rest, b'/')) else {
                break;
            };
            end = from.saturating_add(slash).saturating_add(1);
            prefixes.push(path.get(..end).unwrap_or_default());
        }
        prefixes
    }
}

fn slashes_at(text: &[u8], from: usize) -> usize {
    text.get(from..)
        .unwrap_or_default()
        .iter()
        .take_while(|byte| **byte == b'/')
        .count()
}

fn position_of_the_last(text: &[u8], wanted: u8) -> Option<usize> {
    text.iter().rposition(|byte| *byte == wanted)
}

fn without_dot_folders(text: &mut Vec<u8>, from: usize) {
    let mut last_slash = text
        .get(from..)
        .and_then(|rest| position_of(rest, b'/'))
        .map(|slash| from.saturating_add(slash));
    let mut at = from;
    while at < text.len() {
        let rest = text.get(at..).unwrap_or_default();
        if rest.starts_with(b"/./") {
            text.drain(at.saturating_add(1)..at.saturating_add(3));
        } else if (rest.starts_with(b"/../") || rest == b"/..")
            && let Some(last) = last_slash
        {
            let end = at.saturating_add(4).min(text.len());
            let kept = if rest == b"/.." {
                last
            } else {
                last.saturating_add(1)
            };
            text.drain(kept..end);
        }
        if text.get(at) == Some(&b'/') {
            last_slash = Some(at);
        }
        at = at.saturating_add(1);
    }
}

fn escaped(text: &[u8], bytes_before: usize, from: usize) -> Vec<u8> {
    let mut written = text.get(..from).unwrap_or_default().to_vec();
    let mut left = text.get(from..).unwrap_or_default().iter();
    while let Some(byte) = left.as_slice().first() {
        let whole = written.len().saturating_add(left.as_slice().len());
        if written.len().saturating_add(2) >= LONGEST_CANONICAL_ADDRESS
            || whole.saturating_add(bytes_before) >= LONGEST_CANONICAL_ADDRESS
        {
            break;
        }
        if byte.is_ascii_graphic() && !BYTES_ESCAPED_IN_AN_ADDRESS.contains(byte) {
            written.push(*byte);
        } else {
            written.push(b'%');
            for half in [byte >> 4, byte & 0xf] {
                written.extend(HEXADECIMAL_DIGITS.get(usize::from(half)));
            }
        }
        left.next();
    }
    written
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn canonical(address: &str) -> Option<(String, String)> {
        let address = CanonicalAddress::of(address.as_bytes(), &mut 0)?;
        Some((
            String::from_utf8(address.host).unwrap(),
            String::from_utf8(address.path).unwrap(),
        ))
    }

    #[test]
    fn an_address_is_reduced_to_its_host_and_what_follows_it() {
        for (address, host, path) in [
            ("http://A.Test/B", "a.test", "B"),
            ("http://a.test", "a.test", ""),
            ("http://a.test:80/b", "a.test", "80/b"),
            ("http://user@a.test/b?c#d", "a.test", "b?c%23d"),
            ("http://%61.test/%2562", "a.test", "b"),
            ("http://...a.test/x/./y/../z", "a.test", "x/z"),
            ("http://a.test/x/..", "a.test", ""),
            ("http://a.test/a b\u{e9}", "a.test", "a%20b%C3%A9"),
        ] {
            let expected = Some((host.to_owned(), path.to_owned()));
            assert_eq!(canonical(address), expected, "{address}");
        }
        assert_eq!(canonical("a.test/b"), None);
    }

    #[test]
    fn an_address_is_looked_up_under_its_host_its_domains_and_its_folders() {
        let address =
            CanonicalAddress::of(b"http://1.2.3.4.5.test/a/b/c/d/e.html?q", &mut 0).unwrap();

        assert_eq!(
            address.host_suffixes(),
            [
                &b"5.test"[..],
                b"4.5.test",
                b"3.4.5.test",
                b"2.3.4.5.test",
                b"1.2.3.4.5.test"
            ]
        );
        assert_eq!(
            address.path_prefixes(),
            [
                &b"a/b/c/d/e.html?q"[..],
                b"a/b/c/d/e.html",
                b"",
                b"a/",
                b"a/b/",
                b"a/b/c/"
            ]
        );
        assert_eq!(address.listed_forms().len(), 30);
    }
}
