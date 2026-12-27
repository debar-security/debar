use std::collections::BTreeSet;
use std::fmt;

use zerocopy::little_endian::U32;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

const KEYS_BEFORE_ANY_PASSWORD: [u32; 3] = [0x1234_5678, 0x2345_6789, 0x3456_7890];
const MULTIPLIER: u32 = 134_775_813;
const REVERSED_CRC32_POLYNOMIAL: u32 = 0xedb8_8320;
const CRC32_OF_EACH_BYTE: [u32; 256] = crc32_of_each_byte();

const fn crc32_of_each_byte() -> [u32; 256] {
    let mut table = [0; 256];
    let mut left: &mut [u32] = &mut table;
    let mut byte = 0u32;
    while let [entry, rest @ ..] = left {
        let mut value = byte;
        let mut bit = 0_u32;
        while bit < 8 {
            let folded = if value & 1 == 1 {
                REVERSED_CRC32_POLYNOMIAL
            } else {
                0
            };
            value = (value >> 1) ^ folded;
            bit = bit.saturating_add(1);
        }
        *entry = value;
        byte = byte.saturating_add(1);
        left = rest;
    }
    table
}

#[inline]
fn crc32_step(crc: u32, byte: u8) -> u32 {
    let [low, ..] = crc.to_le_bytes();
    let of_the_byte = CRC32_OF_EACH_BYTE
        .get(usize::from(low ^ byte))
        .copied()
        .unwrap_or(0);
    (crc >> 8) ^ of_the_byte
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ZipCipher {
    keys: [u32; 3],
}

impl fmt::Debug for ZipCipher {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("ZipCipher").finish_non_exhaustive()
    }
}

impl ZipCipher {
    #[must_use]
    pub fn keyed_by(password: &[u8]) -> Self {
        let mut cipher = Self {
            keys: KEYS_BEFORE_ANY_PASSWORD,
        };
        for byte in password {
            cipher.goes_on_past(*byte);
        }
        cipher
    }

    pub fn decipher(&mut self, bytes: &mut [u8]) {
        for byte in bytes {
            *byte ^= self.mask();
            self.goes_on_past(*byte);
        }
    }

    #[inline]
    fn mask(&self) -> u8 {
        let [_, _, third] = self.keys;
        let [low, high, ..] = third.to_le_bytes();
        let odd = u32::from(u16::from_le_bytes([low, high]) | 2);
        let [_, mask, ..] = odd.wrapping_mul(odd ^ 1).to_le_bytes();
        mask
    }

    #[inline]
    fn goes_on_past(&mut self, plain: u8) {
        let [first, second, third] = self.keys;
        let first = crc32_step(first, plain);
        let second = second
            .wrapping_add(first & 0xff)
            .wrapping_mul(MULTIPLIER)
            .wrapping_add(1);
        let [.., highest] = second.to_le_bytes();
        self.keys = [first, second, crc32_step(third, highest)];
    }
}

#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned, Clone, Copy)]
#[repr(C)]
struct KeysOfAPassword {
    keys: [U32; 3],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchivePasswordsMalformed;

#[derive(Clone, Copy)]
pub struct ArchivePasswords<'m> {
    each: &'m [KeysOfAPassword],
}

impl fmt::Debug for ArchivePasswords<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ArchivePasswords")
            .field("count", &self.count())
            .finish_non_exhaustive()
    }
}

impl<'m> ArchivePasswords<'m> {
    pub fn read(bytes: &'m [u8]) -> Result<Self, ArchivePasswordsMalformed> {
        <[KeysOfAPassword]>::ref_from_bytes(bytes)
            .map(|each| Self { each })
            .map_err(|_| ArchivePasswordsMalformed)
    }

    #[must_use]
    pub const fn count(&self) -> usize {
        self.each.len()
    }

    pub fn ciphers_in_the_order_tried(&self) -> impl Iterator<Item = ZipCipher> + 'm {
        self.each.iter().map(|password| ZipCipher {
            keys: password.keys.map(U32::get),
        })
    }
}

pub(crate) fn each_once(mut in_the_order_tried: Vec<ZipCipher>) -> Vec<ZipCipher> {
    let mut met = BTreeSet::new();
    in_the_order_tried.retain(|cipher| met.insert(*cipher));
    in_the_order_tried
}

pub(crate) fn build(in_the_order_tried: &[ZipCipher]) -> Vec<u8> {
    let each: Vec<KeysOfAPassword> = in_the_order_tried
        .iter()
        .map(|cipher| KeysOfAPassword {
            keys: cipher.keys.map(U32::new),
        })
        .collect();
    each.as_bytes().to_vec()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    const HEADER_LENGTH: usize = 12;
    const ENCIPHERED_BY_INFO_ZIP: [u8; 54] = [
        0x73, 0x6d, 0xc8, 0xcc, 0x27, 0x17, 0x0f, 0x89, 0x53, 0x2f, 0xde, 0xf7, 0xca, 0x33, 0x20,
        0x2f, 0x62, 0x2e, 0x19, 0x6a, 0xbc, 0x75, 0x56, 0x29, 0x53, 0x5d, 0xaa, 0x61, 0x4a, 0x54,
        0xf3, 0x5a, 0xfd, 0xdf, 0x78, 0xd4, 0x1e, 0xeb, 0xf8, 0xca, 0x33, 0x50, 0xbf, 0x3f, 0xf5,
        0xde, 0x03, 0x77, 0x5b, 0x05, 0xb5, 0x61, 0xe2, 0xda,
    ];

    #[test]
    fn a_password_s_keys_are_those_the_archive_format_documents() {
        let mut cipher = ZipCipher::keyed_by(b"infected");
        let mut bytes = ENCIPHERED_BY_INFO_ZIP;
        cipher.decipher(&mut bytes);

        assert_eq!(
            bytes.get(HEADER_LENGTH..).unwrap(),
            b"content of a member, twelve and more bytes"
        );
    }

    #[test]
    fn each_password_is_held_once_in_the_order_it_is_tried() {
        let [first, second] = [&b"one"[..], b"two"].map(ZipCipher::keyed_by);
        let bytes = build(&each_once(vec![second, first, second]));
        let passwords = ArchivePasswords::read(&bytes).unwrap();

        assert_eq!(passwords.count(), 2);
        assert!(passwords.ciphers_in_the_order_tried().eq([second, first]));
        assert_eq!(
            ArchivePasswords::read(bytes.get(1..).unwrap()).err(),
            Some(ArchivePasswordsMalformed)
        );
    }

    #[test]
    fn neither_the_keys_nor_the_list_show_what_they_hold() {
        let cipher = ZipCipher::keyed_by(b"one");
        let bytes = build(&[cipher]);
        let passwords = ArchivePasswords::read(&bytes).unwrap();
        let shown = format!("{cipher:?} {passwords:?}");

        assert_eq!(shown, "ZipCipher { .. } ArchivePasswords { count: 1, .. }");
    }
}
