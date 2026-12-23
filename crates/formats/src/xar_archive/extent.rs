use crate::xml::names::{LocalName, ShortText};
use crate::xml::strict::ShortValue;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    Stored,
    Zlib,
    LzmaAlone,
    Bzip2,
    Xz,
    Unknown,
}

impl Encoding {
    pub fn as_the_reference_reads_it(style: Option<&ShortValue>) -> Self {
        style.map_or(Self::Stored, |style| Self::of(|known| style.is(known)))
    }

    pub fn of_any_case(style: Option<&ShortValue>) -> Self {
        style.map_or(Self::Stored, |style| {
            Self::of(|known| style.is_in_any_case(known))
        })
    }

    fn of(is: impl Fn(&[u8]) -> bool) -> Self {
        [
            (&b"application/octet-stream"[..], Self::Stored),
            (b"application/x-gzip", Self::Zlib),
            (b"application/x-bzip2", Self::Bzip2),
            (b"application/x-lzma", Self::LzmaAlone),
            (b"application/x-xz", Self::Xz),
        ]
        .into_iter()
        .find(|(style, _)| is(style))
        .map_or(Self::Unknown, |(_, encoding)| encoding)
    }
}

const _: () = assert!(ShortText::<24>::LONGEST >= b"application/octet-stream".len());

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    Offset,
    Length,
    Size,
}

impl Field {
    pub fn named(name: &LocalName) -> Option<Self> {
        if name.is(b"offset") {
            Some(Self::Offset)
        } else if name.is(b"length") {
            Some(Self::Length)
        } else if name.is(b"size") {
            Some(Self::Size)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extent {
    pub offset: u64,
    pub length: u64,
    pub size: Option<u64>,
    pub encoding: Encoding,
}

impl Extent {
    pub fn is_the_same_as(self, other: Self) -> bool {
        self.offset == other.offset
            && self.length == other.length
            && self.encoding == other.encoding
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Fields {
    offset: Option<u64>,
    length: Option<u64>,
    size: Option<u64>,
    pub encoding: Encoding,
}

impl Fields {
    pub const NONE_YET: Self = Self {
        offset: None,
        length: None,
        size: None,
        encoding: Encoding::Stored,
    };

    pub const fn take(&mut self, field: Field, value: u64) {
        match field {
            Field::Offset => self.offset = Some(value),
            Field::Length => self.length = Some(value),
            Field::Size => self.size = Some(value),
        }
    }

    pub fn as_the_reference_needs_them(self) -> Option<Extent> {
        self.size.and_then(|_| self.of_a_member())
    }

    pub fn of_a_member(self) -> Option<Extent> {
        Some(Extent {
            offset: self.offset?,
            length: self.length?,
            size: self.size,
            encoding: self.encoding,
        })
    }

    pub fn of_the_archive_itself(self) -> Option<Extent> {
        Some(Extent {
            offset: self.offset?,
            length: self.size?,
            size: self.size,
            encoding: Encoding::Stored,
        })
    }

    pub const fn are_none(self) -> bool {
        self.offset.is_none() && self.length.is_none() && self.size.is_none()
    }
}
