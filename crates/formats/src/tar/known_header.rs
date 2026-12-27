use debar_image::ObjectKind;

use crate::tar::header::{Block, Recognised, recognised_header};

const AFTER_THE_DEVICES_BYTES: usize = 167;
const AFTER_THE_LINK_BYTES: usize = 255;
const DIGEST_IN_THE_LINK_OF_APK_TOOLS: &[u8; 11] = b"\0\0\0APK2@\0\x14\0";
const NO_OWNER: &[u8] = b"       \0";
const SPACE: u8 = b' ';
const START_IN_BASE_256_BYTES: usize = 4;
const START_OF_A_NUMBER_IN_BASE_256: &[u8] = &[0x80, 0, 0, 0];
const START_OF_A_NEGATIVE_NUMBER: &[u8] = &[0xff; START_IN_BASE_256_BYTES];
const TIME_IN_BASE_256_BYTES: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KnownHeader {
    entry: KnownEntry,
    opened_as: ObjectKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KnownEntry {
    File {
        size: u64,
        is_named_as_a_folder: bool,
    },
    ListOfAFolder {
        size: u64,
    },
    SparseFile,
    WithoutData,
    WithoutDataForItsSize,
    LongName {
        size: u64,
    },
    LongLink {
        size: u64,
    },
    Records {
        size: u64,
    },
    RecordsOnlySomeReadersKnow {
        size: u64,
    },
    RecordsForEveryFile {
        size: u64,
    },
}

impl KnownHeader {
    pub fn of(block: &Block) -> Option<Self> {
        let opened_as = match recognised_header(block)? {
            Recognised::Standard => ObjectKind::PosixTar,
            Recognised::OldFashioned => ObjectKind::OldTar,
        };
        let mut fields = Fields(block);
        let name = Text::known(fields.next::<100>()?)?;
        Octal::known(fields.next::<8>()?)?;
        Number::known(fields.next::<8>()?)?;
        Number::known(fields.next::<8>()?)?;
        let size = Octal::known(fields.next::<12>()?)?;
        Number::known(fields.next::<12>()?)?;
        Octal::known(fields.next::<8>()?)?.value?;
        let [type_flag] = *fields.next::<1>()?;
        Link::known(fields.next::<100>()?)?.is_of(type_flag)?;
        let after_the_link = fields.next::<AFTER_THE_LINK_BYTES>()?;
        fields.are_all_taken()?;
        let (writer, prefix) = Writer::and_prefix_known(after_the_link, type_flag)?;
        let entry = KnownEntry::known(type_flag, writer, name, prefix, size)?;
        Some(Self { entry, opened_as })
    }

    pub const fn entry(self) -> KnownEntry {
        self.entry
    }

    pub const fn opened_as(self) -> ObjectKind {
        self.opened_as
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Link {
    Empty,
    Name,
    DigestOfApkTools,
}

impl Link {
    fn known(field: &[u8; 100]) -> Option<Self> {
        let mut fields = Fields(field);
        if fields.next::<11>()? == DIGEST_IN_THE_LINK_OF_APK_TOOLS {
            fields.next::<20>()?;
            Zeros::known(fields.next::<69>()?)?;
            fields.are_all_taken()?;
            return Some(Self::DigestOfApkTools);
        }
        Text::known(field).map(|text| {
            if text.0.is_empty() {
                Self::Empty
            } else {
                Self::Name
            }
        })
    }

    fn is_of(self, type_flag: u8) -> Option<()> {
        match self {
            Self::Empty => true,
            Self::Name => matches!(type_flag, b'1' | b'2' | b'x' | b'K' | b'L'),
            Self::DigestOfApkTools => type_flag == b'0',
        }
        .then_some(())
    }
}

impl KnownEntry {
    fn known(
        type_flag: u8,
        writer: Writer,
        name: Text<'_>,
        prefix: Text<'_>,
        size: Octal,
    ) -> Option<Self> {
        let is_a_nameless_folder = type_flag == b'5' && !prefix.0.is_empty();
        if name.0.is_empty() && !is_a_nameless_folder {
            return None;
        }
        let without_data = || (size.value == Some(0)).then_some(Self::WithoutData);
        let of_metadata = || size.value.filter(|size| *size > 0);
        let is_named_as_a_folder = name.0.ends_with(b"/");
        let holds_data = size.value.is_none_or(|size| size > 0);
        if is_named_as_a_folder && holds_data && matches!(type_flag, 0 | b'K' | b'L') {
            return None;
        }
        match (type_flag, writer) {
            (0, Writer::Old | Writer::Gnu | Writer::Posix) | (b'0', _) | (b'7', Writer::Posix) => {
                Some(Self::File {
                    size: size.value?,
                    is_named_as_a_folder,
                })
            }
            (b'1', Writer::Old | Writer::Posix) | (b'5', Writer::Posix) => {
                Some(match size.value? {
                    0 => Self::WithoutData,
                    _ => Self::WithoutDataForItsSize,
                })
            }
            (b'1' | b'2' | b'5', _)
            | (b'3' | b'4' | b'6', Writer::Gnu | Writer::Posix | Writer::Star) => without_data(),
            (b'V', Writer::Old) => (size.value.unwrap_or(0) == 0).then_some(Self::WithoutData),
            (b'D', Writer::Gnu) => size.value.map(|size| Self::ListOfAFolder { size }),
            (b'S', Writer::Gnu) => size.value.map(|_| Self::SparseFile),
            (b'L', _) => of_metadata().map(|size| Self::LongName { size }),
            (b'K', Writer::Gnu | Writer::Posix | Writer::Star) => {
                of_metadata().map(|size| Self::LongLink { size })
            }
            (b'x', Writer::Posix) => of_metadata().map(|size| Self::Records { size }),
            (b'X', Writer::Posix) => {
                of_metadata().map(|size| Self::RecordsOnlySomeReadersKnow { size })
            }
            (b'g', Writer::Posix) => of_metadata().map(|size| Self::RecordsForEveryFile { size }),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Writer {
    Old,
    Gnu,
    Posix,
    PosixWithoutVersion,
    Star,
}

impl Writer {
    fn and_prefix_known(
        after_the_link: &[u8; AFTER_THE_LINK_BYTES],
        type_flag: u8,
    ) -> Option<(Self, Text<'_>)> {
        let mut fields = Fields(after_the_link);
        if let Some(writer) = Self::known(*fields.next::<8>()?) {
            let prefix = writer.fields_after_its_mark(&mut fields, type_flag)?;
            fields.are_all_taken()?;
            return Some((writer, prefix));
        }
        prefix_of_star(after_the_link).map(|prefix| (Self::Star, prefix))
    }

    fn known(mark: [u8; 8]) -> Option<Self> {
        match &mark {
            [0, 0, 0, 0, 0, 0, 0, 0] => Some(Self::Old),
            b"ustar  \0" => Some(Self::Gnu),
            b"ustar\x0000" => Some(Self::Posix),
            b"ustar\0\0\0" | b"ustar \0\0" => Some(Self::PosixWithoutVersion),
            _ => None,
        }
    }

    fn fields_after_its_mark<'b>(self, fields: &mut Fields<'b>, type_flag: u8) -> Option<Text<'b>> {
        let user = Text::known(fields.next::<32>()?)?;
        let group = Text::known(fields.next::<32>()?)?;
        Octal::known(fields.next::<8>()?)?;
        Octal::known(fields.next::<8>()?)?;
        match self {
            Self::Old => {
                (user.0.is_empty() && group.0.is_empty()).then_some(())?;
                prefix_alone(fields.next::<AFTER_THE_DEVICES_BYTES>()?)
            }
            Self::Gnu => {
                Number::known(fields.next::<12>()?)?;
                Number::known(fields.next::<12>()?)?;
                let of_a_sparse_file = fields.next::<143>()?;
                if type_flag != b'S' {
                    Zeros::known(of_a_sparse_file)?;
                }
                Some(Text(&[]))
            }
            Self::Posix => known_prefix(fields.next::<AFTER_THE_DEVICES_BYTES>()?),
            Self::PosixWithoutVersion | Self::Star => {
                prefix_alone(fields.next::<AFTER_THE_DEVICES_BYTES>()?)
            }
        }
    }
}

fn prefix_of_star(after_the_link: &[u8]) -> Option<Text<'_>> {
    let mut fields = Fields(after_the_link);
    (fields.next::<1>()? == b"1").then_some(())?;
    Octal::known(fields.next::<8>()?)?;
    Octal::known(fields.next::<12>()?)?;
    Octal::known(fields.next::<11>()?)?;
    fields.next::<1>()?;
    Octal::known(fields.next::<12>()?)?;
    Octal::known(fields.next::<12>()?)?;
    Text::known(fields.next::<16>()?)?;
    Text::known(fields.next::<15>()?)?;
    let prefix = Text::known(fields.next::<155>()?)?;
    Zeros::known(fields.next::<8>()?)?;
    (fields.next::<4>()? == b"tar\0").then_some(())?;
    fields.are_all_taken()?;
    Some(prefix)
}

fn known_prefix(field: &[u8; AFTER_THE_DEVICES_BYTES]) -> Option<Text<'_>> {
    prefix_alone(field).or_else(|| prefix_and_times(field))
}

fn prefix_alone(field: &[u8]) -> Option<Text<'_>> {
    let mut fields = Fields(field);
    let prefix = Text::known(fields.next::<155>()?)?;
    Zeros::known(fields.next::<12>()?)?;
    fields.are_all_taken()?;
    Some(prefix)
}

fn prefix_and_times(field: &[u8]) -> Option<Text<'_>> {
    let mut fields = Fields(field);
    let prefix = Text::known(fields.next::<131>()?)?;
    Octal::known(fields.next::<12>()?)?;
    Octal::known(fields.next::<12>()?)?;
    Zeros::known(fields.next::<8>()?)?;
    matches!(fields.next::<4>()?, b"tar\0" | b"\0\0\0\0").then_some(())?;
    fields.are_all_taken()?;
    Some(prefix)
}

struct Fields<'b>(&'b [u8]);

impl<'b> Fields<'b> {
    fn next<const BYTES: usize>(&mut self) -> Option<&'b [u8; BYTES]> {
        let (field, rest) = self.0.split_first_chunk()?;
        self.0 = rest;
        Some(field)
    }

    fn are_all_taken(&self) -> Option<()> {
        self.0.is_empty().then_some(())
    }
}

#[derive(Debug, Clone, Copy)]
struct Text<'b>(&'b [u8]);

impl<'b> Text<'b> {
    fn known(field: &'b [u8]) -> Option<Self> {
        let length = field
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(field.len());
        let (text, rest) = field.split_at_checked(length)?;
        Zeros::known(rest)?;
        Some(Self(text))
    }
}

struct Zeros;

impl Zeros {
    fn known(field: &[u8]) -> Option<Self> {
        field.iter().all(|byte| *byte == 0).then_some(Self)
    }
}

#[derive(Debug, Clone, Copy)]
struct Octal {
    value: Option<u64>,
}

impl Octal {
    fn known(field: &[u8]) -> Option<Self> {
        let blanks = field.iter().take_while(|byte| **byte == SPACE).count();
        let (_, written) = field.split_at_checked(blanks)?;
        let digits = written
            .iter()
            .take_while(|byte| matches!(**byte, b'0'..=b'7'))
            .count();
        let (digits, rest) = written.split_at_checked(digits)?;
        if !rest.iter().all(|byte| matches!(*byte, 0 | SPACE)) {
            return None;
        }
        let value = digits.iter().fold(0u64, |value, digit| {
            value.wrapping_shl(3) | u64::from(digit.wrapping_sub(b'0'))
        });
        let is_empty = digits.is_empty();
        (!is_empty || blanks == 0).then_some(Self {
            value: (!is_empty).then_some(value),
        })
    }
}

struct Number;

impl Number {
    fn known(field: &[u8]) -> Option<Self> {
        let (start, number) = field.split_at_checked(START_IN_BASE_256_BYTES)?;
        let is_below_zero = number.first().is_some_and(|byte| *byte >= 0x80);
        let is_a_time = number.len() == TIME_IN_BASE_256_BYTES;
        let is_known = match start {
            START_OF_A_NUMBER_IN_BASE_256 => !(is_a_time && is_below_zero),
            START_OF_A_NEGATIVE_NUMBER => is_below_zero,
            _ => Octal::known(field).is_some() || (!is_a_time && field == NO_OWNER),
        };
        is_known.then_some(Self)
    }
}
