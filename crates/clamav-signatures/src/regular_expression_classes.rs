use regex_syntax::hir::{Class, ClassBytes, ClassBytesRange, Hir};

const CASE_BIT: u8 = 0x20;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ByteClass([u64; 4]);

impl ByteClass {
    fn word_and_bit(byte: u8) -> (usize, u64) {
        (usize::from(byte >> 6), 1u64 << (byte & 63))
    }

    pub fn insert(&mut self, byte: u8) {
        let (word, bit) = Self::word_and_bit(byte);
        if let Some(slot) = self.0.get_mut(word) {
            *slot |= bit;
        }
    }

    #[must_use]
    pub fn contains(&self, byte: u8) -> bool {
        let (word, bit) = Self::word_and_bit(byte);
        self.0.get(word).is_some_and(|slot| slot & bit != 0)
    }

    pub fn insert_range(&mut self, low: u8, high: u8) {
        for byte in low..=high {
            self.insert(byte);
        }
    }

    pub fn insert_all(&mut self, other: &Self) {
        for (slot, other) in self.0.iter_mut().zip(other.0) {
            *slot |= other;
        }
    }

    #[must_use]
    pub fn complement(&self) -> Self {
        Self(self.0.map(|word| !word))
    }

    #[must_use]
    pub fn joined_with(&self, other: &Self) -> Self {
        self.combined(other, |own, other| own | other)
    }

    #[must_use]
    pub fn shared_with(&self, other: &Self) -> Self {
        self.combined(other, |own, other| own & other)
    }

    #[must_use]
    pub fn in_one_only(&self, other: &Self) -> Self {
        self.combined(other, |own, other| own ^ other)
    }

    fn combined(&self, other: &Self, combine: fn(u64, u64) -> u64) -> Self {
        let mut combined = *self;
        for (slot, other) in combined.0.iter_mut().zip(other.0) {
            *slot = combine(*slot, other);
        }
        combined
    }

    #[must_use]
    pub fn of(bytes: impl IntoIterator<Item = u8>) -> Self {
        let mut class = Self::default();
        for byte in bytes {
            class.insert(byte);
        }
        class
    }

    #[must_use]
    pub fn of_ranges(ranges: &[(u8, u8)]) -> Self {
        let mut class = Self::default();
        for (low, high) in ranges {
            class.insert_range(*low, *high);
        }
        class
    }

    #[must_use]
    pub fn of_the_letter(byte: u8, caseless: bool) -> Self {
        let letter = Self::of([byte]);
        if caseless {
            letter.case_folded()
        } else {
            letter
        }
    }

    #[must_use]
    pub fn case_folded(&self) -> Self {
        let mut folded = *self;
        for byte in 0..=u8::MAX {
            if self.contains(byte) && byte.is_ascii_alphabetic() {
                folded.insert(byte ^ CASE_BIT);
            }
        }
        folded
    }
}

const DIGITS: [(u8, u8); 1] = [(b'0', b'9')];
const WORD: [(u8, u8); 4] = [(b'0', b'9'), (b'A', b'Z'), (b'_', b'_'), (b'a', b'z')];
const SPACE: [(u8, u8); 2] = [(b'\t', b'\r'), (b' ', b' ')];

const HORIZONTAL_SPACE: [(u8, u8); 3] = [(b'\t', b'\t'), (b' ', b' '), (0xa0, 0xa0)];
const VERTICAL_SPACE: [(u8, u8); 2] = [(b'\n', b'\r'), (0x85, 0x85)];

type ByteRanges = &'static [(u8, u8)];

const POSIX_CLASSES: [(&[u8], ByteRanges); 14] = [
    (b"alnum", &[(b'0', b'9'), (b'A', b'Z'), (b'a', b'z')]),
    (b"alpha", &[(b'A', b'Z'), (b'a', b'z')]),
    (b"ascii", &[(0, 0x7f)]),
    (b"blank", &[(b'\t', b'\t'), (b' ', b' ')]),
    (b"cntrl", &[(0, 0x1f), (0x7f, 0x7f)]),
    (b"digit", &DIGITS),
    (b"graph", &[(0x21, 0x7e)]),
    (b"lower", &[(b'a', b'z')]),
    (b"print", &[(0x20, 0x7e)]),
    (
        b"punct",
        &[(0x21, 0x2f), (0x3a, 0x40), (0x5b, 0x60), (0x7b, 0x7e)],
    ),
    (b"space", &SPACE),
    (b"upper", &[(b'A', b'Z')]),
    (b"word", &WORD),
    (b"xdigit", &[(b'0', b'9'), (b'A', b'F'), (b'a', b'f')]),
];

#[must_use]
pub fn word_bytes() -> ByteClass {
    ByteClass::of_ranges(&WORD)
}

#[must_use]
pub fn space_bytes() -> ByteClass {
    ByteClass::of_ranges(&SPACE)
}

#[must_use]
pub fn horizontal_space() -> ByteClass {
    ByteClass::of_ranges(&HORIZONTAL_SPACE)
}

#[must_use]
pub fn vertical_space() -> ByteClass {
    ByteClass::of_ranges(&VERTICAL_SPACE)
}

#[must_use]
pub fn posix_class_named(name: &[u8]) -> Option<ByteClass> {
    POSIX_CLASSES
        .iter()
        .find(|(known, _)| *known == name)
        .map(|(_, ranges)| ByteClass::of_ranges(ranges))
}

#[must_use]
pub fn class_hir(class: &ByteClass) -> Hir {
    let mut ranges = Vec::new();
    let mut start: Option<u8> = None;
    for byte in 0..=u8::MAX {
        match (class.contains(byte), start) {
            (true, None) => start = Some(byte),
            (false, Some(low)) => {
                ranges.push(ClassBytesRange::new(low, byte.saturating_sub(1)));
                start = None;
            }
            _ => {}
        }
    }
    if let Some(low) = start {
        ranges.push(ClassBytesRange::new(low, u8::MAX));
    }
    Hir::class(Class::Bytes(ClassBytes::new(ranges)))
}

#[must_use]
pub fn any_byte() -> Hir {
    class_hir(&ByteClass::default().complement())
}

#[must_use]
pub fn folded_literal(byte: u8, caseless: bool) -> Hir {
    if caseless && byte.is_ascii_alphabetic() {
        class_hir(&ByteClass::of([byte, byte ^ CASE_BIT]))
    } else {
        Hir::literal(vec![byte])
    }
}
