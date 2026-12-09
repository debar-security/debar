use std::fmt;

pub const REFERENCE_SCANNER_NAMES: [&str; 9] = [
    "clamav",
    "clamd",
    "clamscan",
    "clamdscan",
    "freshclam",
    "libclamav",
    "sigtool",
    "cvdupdate",
    "clam av",
];

pub enum AllowedPath {
    File(&'static str),
    Under(&'static str),
}

pub const MAY_NAME_THE_REFERENCE_SCANNER: [AllowedPath; 8] = [
    AllowedPath::File("PRODUCT.md"),
    AllowedPath::File("README.md"),
    AllowedPath::Under("specs/"),
    AllowedPath::Under("crates/compat-clamav/"),
    AllowedPath::Under("crates/clamav-signatures/"),
    AllowedPath::Under("crates/clamav-update-rules/"),
    AllowedPath::File("xtask/src/reference_mentions.rs"),
    AllowedPath::File("crates/formats/src/mail/output.rs"),
];

pub struct AllowedBytes {
    pub path: &'static str,
    pub bytes: &'static [u8],
}

pub const MAY_HOLD_THE_REFERENCE_SCANNERS_OWN_BYTES: [AllowedBytes; 2] = [AllowedBytes {
    path: "crates/formats/src/upx_packed_executables/fixed_headers.rs",
    bytes: br"This file was created by ClamAV for internal use and should not be run.\r\nClamAV - A GPL virus scanner - http://www.clamav.net\r\n$",
}, AllowedBytes {
    path: "acceptance/src/database_container.rs",
    bytes: b"ClamAV-VDB",
}];

pub const SUPPORTED_FORMAT_PART_NAMES: [&str; 6] = [
    "crates/clamav-signatures",
    "debar-clamav-signatures",
    "debar_clamav_signatures",
    "crates/clamav-update-rules",
    "debar-clamav-update-rules",
    "debar_clamav_update_rules",
];

#[derive(Debug, PartialEq, Eq)]
pub struct Mention {
    pub path: String,
    pub line: Option<usize>,
    pub name: &'static str,
}

impl fmt::Display for Mention {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let place = match self.line {
            Some(line) => format!("{}:{line}", self.path),
            None => format!("the path {}", self.path),
        };
        write!(
            formatter,
            "{place} names the reference scanner (\"{}\"); a committed file names it only to state the supported format and the compatibility surface (Constitution §4), and the rest belongs in study/",
            self.name
        )
    }
}

#[must_use]
pub fn mentions(path: &str, content: &[u8]) -> Vec<Mention> {
    if MAY_NAME_THE_REFERENCE_SCANNER
        .iter()
        .any(|allowed| allowed.covers(path))
    {
        return Vec::new();
    }
    let in_path = first_name_in(path.as_bytes()).map(|name| Mention {
        path: path.to_owned(),
        line: None,
        name,
    });
    let in_content = (1..)
        .zip(content.split(|byte| *byte == b'\n'))
        .filter_map(|(line, text)| {
            first_name_in(&without_allowed_bytes(path, text)).map(|name| Mention {
                path: path.to_owned(),
                line: Some(line),
                name,
            })
        });
    in_path.into_iter().chain(in_content).collect()
}

impl AllowedPath {
    fn covers(&self, path: &str) -> bool {
        match self {
            Self::File(allowed) => path == *allowed,
            Self::Under(directory) => path.starts_with(directory),
        }
    }
}

fn without_allowed_bytes(path: &str, text: &[u8]) -> Vec<u8> {
    let mut kept = text.to_vec();
    for allowed in MAY_HOLD_THE_REFERENCE_SCANNERS_OWN_BYTES
        .iter()
        .filter(|allowed| allowed.path == path)
    {
        kept = blanked(&kept, allowed.bytes);
    }
    kept
}

fn blanked(text: &[u8], allowed: &[u8]) -> Vec<u8> {
    let mut kept = Vec::with_capacity(text.len());
    let mut rest = text;
    while !rest.is_empty() {
        if !allowed.is_empty()
            && let Some(after) = rest.strip_prefix(allowed)
        {
            kept.push(b' ');
            rest = after;
        } else if let Some((first, after)) = rest.split_first() {
            kept.push(*first);
            rest = after;
        }
    }
    kept
}

fn first_name_in(text: &[u8]) -> Option<&'static str> {
    let lowered = without_part_names(text.to_ascii_lowercase());
    REFERENCE_SCANNER_NAMES.into_iter().find(|name| {
        lowered
            .windows(name.len())
            .any(|window| window == name.as_bytes())
    })
}

fn without_part_names(mut lowered: Vec<u8>) -> Vec<u8> {
    for part_name in SUPPORTED_FORMAT_PART_NAMES {
        let part_name = part_name.as_bytes();
        let mut kept = Vec::with_capacity(lowered.len());
        let mut rest = lowered.as_slice();
        while !rest.is_empty() {
            if let Some(after) = rest.strip_prefix(part_name) {
                kept.push(b' ');
                rest = after;
            } else if let Some((first, after)) = rest.split_first() {
                kept.push(*first);
                rest = after;
            }
        }
        lowered = kept;
    }
    lowered
}
