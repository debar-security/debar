const START_TESTED: usize = 16;
const LHA_METHOD_AT: usize = 2;

debar_image::listed_enum! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum UnopenedFormat {
        SymbianInstaller,
        OneNote,
        Lha,
        AppleDiskImage,
        EncryptedAppleDiskImage,
    }
}

const FIRST_BYTES: [(&[u8], UnopenedFormat); 5] = [
    (
        b"\x7a\x1a\x20\x10\0\0\0\0",
        UnopenedFormat::SymbianInstaller,
    ),
    (
        b"\xa1\x2f\xff\x43\xd9\xef\x76\x4c\x9e\xe2\x10\xea\x57\x22\x76\x5f",
        UnopenedFormat::OneNote,
    ),
    (b"sprs\0\0\0\x02", UnopenedFormat::AppleDiskImage),
    (b"sprs\0\0\0\x03", UnopenedFormat::AppleDiskImage),
    (
        b"encrcdsa\0\0\0\x02",
        UnopenedFormat::EncryptedAppleDiskImage,
    ),
];

#[must_use]
pub fn unopened_format(first_bytes: &[u8]) -> Option<UnopenedFormat> {
    let start = first_bytes.get(..START_TESTED)?;
    FIRST_BYTES
        .iter()
        .find(|(bytes, _)| start.starts_with(bytes))
        .map(|(_, format)| *format)
        .or_else(|| holds_an_lha_method(start).then_some(UnopenedFormat::Lha))
}

fn holds_an_lha_method(start: &[u8]) -> bool {
    matches!(
        start.get(LHA_METHOD_AT..),
        Some(
            [b'-', b'l', b'h' | b'z', b'0'..=b'9' | b'a'..=b'e', b'-', ..]
            | [b'-', b'p', b'm', b'0'..=b'9' | b's', b'-', ..],
        )
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn format_of(start: &[u8]) -> Option<UnopenedFormat> {
        let mut bytes = start.to_vec();
        bytes.resize(64, 0);
        unopened_format(&bytes)
    }

    #[test]
    fn a_format_is_known_by_its_first_bytes() {
        for (start, format) in [
            (
                &b"\x7a\x1a\x20\x10\0\0\0\0\x07\xa9\x01\x20"[..],
                Some(UnopenedFormat::SymbianInstaller),
            ),
            (b"\x7a\x1a\x20\x10\x01\0\0\0", None),
            (b"!I-pm2-\xca\xeb", Some(UnopenedFormat::Lha)),
            (b"\x1a\x7c-lh8-\x04\xb7", Some(UnopenedFormat::Lha)),
            (b"\x1a\x7c-lhz-\x04\xb7", None),
            (b"a -pm2 b", None),
            (b"sprs\0\0\0\x03", Some(UnopenedFormat::AppleDiskImage)),
            (b"sprs\0\0\0\x02", Some(UnopenedFormat::AppleDiskImage)),
            (b"sprs of parsley", None),
            (
                b"encrcdsa\0\0\0\x02",
                Some(UnopenedFormat::EncryptedAppleDiskImage),
            ),
        ] {
            assert_eq!(format_of(start), format, "{start:?}");
        }
    }

    #[test]
    fn an_object_shorter_than_a_start_is_no_format() {
        assert_eq!(unopened_format(b"\x7a\x1a\x20\x10\0\0\0\0"), None);
    }
}
