const CAPITAL_I_WITH_A_DOT: u16 = 0x0130;
const SMALL_I_WITHOUT_A_DOT: u16 = 0x0131;
const KELVIN_SIGN: u16 = 0x212a;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectedPart {
    Information,
    Package,
}

impl ProtectedPart {
    const EACH: [Self; 2] = [Self::Information, Self::Package];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Information => "encryptioninfo",
            Self::Package => "encryptedpackage",
        }
    }

    pub fn begins_the_name(units: &[[u8; 2]]) -> Option<Self> {
        Self::EACH.into_iter().find(|part| {
            let name = part.name().as_bytes();
            units.get(..name.len()).is_some_and(|units| {
                units
                    .iter()
                    .zip(name)
                    .all(|(unit, letter)| letter_in_lowercase(*unit) == Some(*letter))
            })
        })
    }
}

fn letter_in_lowercase(unit: [u8; 2]) -> Option<u8> {
    match u16::from_le_bytes(unit) {
        CAPITAL_I_WITH_A_DOT | SMALL_I_WITHOUT_A_DOT => Some(b'i'),
        KELVIN_SIGN => Some(b'k'),
        unit => u8::try_from(unit)
            .ok()
            .map(|unit| unit.to_ascii_lowercase()),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn part_named(name: &str) -> Option<ProtectedPart> {
        let units: Vec<[u8; 2]> = name.encode_utf16().map(u16::to_le_bytes).collect();
        ProtectedPart::begins_the_name(&units)
    }

    #[test]
    fn a_part_is_known_by_the_letters_its_name_begins_with_in_any_case() {
        let information = Some(ProtectedPart::Information);
        let package = Some(ProtectedPart::Package);
        for (name, part) in [
            ("EncryptionInfo", information),
            ("eNCRYPTIONiNFO", information),
            ("EncryptionInfo\0behind", information),
            ("EncryptionInfoX", information),
            ("Encrypt\u{131}onInfo", information),
            ("Encrypt\u{130}onInfo", information),
            ("EncryptedPackage", package),
            ("EncryptedPac\u{212a}age", package),
            ("EncryptionInf", None),
            ("Encryption\0Info", None),
            (" EncryptionInfo", None),
            ("EncryptedPackagf", None),
            ("Encr\u{ff59}ptedPackage", None),
            ("", None),
        ] {
            assert_eq!(part_named(name), part, "{name:?}");
        }
    }
}
