use debar_matching::ByteWork;
use debar_platform::input::{InputError, ObjectBytes};

use crate::module::ObjectWindow;
use crate::object::Object;
use crate::tar::extended_records::{KEYS_OF_A_SPARSE_FILE, first_record};
use crate::tar::header::{BLOCK_BYTES, blocks_for, states_data_by_its_numbers_alone};
use crate::unix_path::{LONGEST_PATH, is_a_path_a_reader_can_open};

const BYTES_OF_A_LIST_FOR_A_UNIT: u64 = 4;
const RECORDS_READ_AT_ONCE: u64 = 192 * 1024;
const UNITS_FOR_A_RECORD: u64 = 16;
const KEYS: &[(&[u8], Value)] = &[
    (b"path", Value::Path),
    (b"linkpath", Value::Path),
    (b"size", Value::Size),
    (b"mtime", Value::Line),
    (b"atime", Value::Line),
    (b"ctime", Value::Line),
    (b"uid", Value::Line),
    (b"gid", Value::Line),
    (b"uname", Value::Line),
    (b"gname", Value::Line),
    (b"comment", Value::Bytes),
    (b"hdrcharset", Value::Line),
    (b"GNU.dumpdir", Value::Bytes),
    (b"LIBARCHIVE.creationtime", Value::Line),
    (b"MSWINDOWS.fileattr", Value::Line),
    (b"MSWINDOWS.rawsd", Value::Line),
    (b"GNU.crc32", Value::Line),
    (b"LIBARCHIVE.symlinktype", Value::Line),
    (b"MSWINDOWS.mountpoint", Value::Line),
    (b"MSWINDOWS.sd", Value::Line),
    (b"RHT.security.selinux", Value::Bytes),
    (b"SCHILY.acl.ace", Value::Bytes),
    (b"SCHILY.dev", Value::Line),
    (b"SCHILY.devmajor", Value::Line),
    (b"SCHILY.devminor", Value::Line),
    (b"SCHILY.ino", Value::Line),
    (b"SCHILY.nlink", Value::Line),
    (b"SCHILY.fflags", Value::Line),
    (b"SCHILY.acl.access", Value::Bytes),
    (b"SCHILY.acl.default", Value::Bytes),
];
const STARTS_OF_KEYS: &[(&[u8], Value)] = &[
    (b"SCHILY.xattr.", Value::Bytes),
    (b"LIBARCHIVE.xattr.", Value::Bytes),
    (b"MSWINDOWS.xattr.", Value::Bytes),
];
const VENDORS_WHOSE_KEYS_READERS_KNOW: [&[u8]; 7] = [
    b"GNU",
    b"GOLANG",
    b"LIBARCHIVE",
    b"MSWINDOWS",
    b"RHT",
    b"SCHILY",
    b"SUN",
];
const KEYS_FOR_EVERY_FILE: &[&[u8]] = &[
    b"GNU.volume.label",
    b"SCHILY.archtype",
    b"SCHILY.release",
    b"SCHILY.volhdr.blocksize",
    b"SCHILY.volhdr.dumpdate",
    b"SCHILY.volhdr.volno",
];

const LETTERS_OF_ITEMS: &[u8] = b"YNDRTX";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InAList {
    AnItem,
    AName,
    Zeros,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Value {
    Path,
    Size,
    Line,
    Bytes,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct KnownRecords {
    size: Option<u64>,
    names_a_folder: Option<bool>,
    of_a_sparse_file: bool,
    names_a_link: bool,
}

impl KnownRecords {
    pub fn of(archive: &Object<'_>, data: ObjectWindow) -> Result<Option<Self>, InputError> {
        Self::when_every_record_is(archive, data, Self::with)
    }

    pub fn for_every_file(archive: &Object<'_>, data: ObjectWindow) -> Result<bool, InputError> {
        let known = Self::when_every_record_is(archive, data, |known, key, value| {
            let is_known = if KEYS_FOR_EVERY_FILE.contains(&key) {
                is_a_line(value)
            } else {
                match value_of(key)? {
                    Value::Path | Value::Size => false,
                    Value::Line => is_a_line(value),
                    Value::Bytes => true,
                }
            };
            is_known.then_some(known)
        })?;
        Ok(known.is_some())
    }

    pub const fn size(self) -> Option<u64> {
        self.size
    }

    pub const fn names_a_folder(self) -> Option<bool> {
        self.names_a_folder
    }

    pub const fn of_a_sparse_file(self) -> bool {
        self.of_a_sparse_file
    }

    fn when_every_record_is(
        archive: &Object<'_>,
        data: ObjectWindow,
        with: impl Fn(Self, &[u8], &[u8]) -> Option<Self>,
    ) -> Result<Option<Self>, InputError> {
        let mut known = Self::default();
        let mut at = data.offset;
        let mut piece = Vec::new();
        while at < data.end() {
            let read = data.end().saturating_sub(at).min(RECORDS_READ_AT_ONCE);
            archive
                .work()
                .charge_bytes_within_the_budget(ByteWork::Decoded, read)?;
            piece.resize(usize::try_from(read).unwrap_or(0), 0);
            archive.read_at(at, &mut piece)?;
            let mut whole = 0usize;
            while let Some(record) = piece.get(whole..).and_then(first_record) {
                archive
                    .work()
                    .charge_within_the_budget(UNITS_FOR_A_RECORD)?;
                let Some(with_this) =
                    key_and_value(record).and_then(|(key, value)| with(known, key, value))
                else {
                    return Ok(None);
                };
                known = with_this;
                whole = whole.saturating_add(record.len());
            }
            if whole == 0 {
                return Ok(None);
            }
            at = at.saturating_add(u64::try_from(whole).unwrap_or(u64::MAX));
        }
        Ok(is_filled_with_zeros(archive, data)?.then_some(known))
    }

    fn with(mut self, key: &[u8], value: &[u8]) -> Option<Self> {
        if KEYS_OF_A_SPARSE_FILE
            .iter()
            .any(|start| key.starts_with(start))
        {
            self.of_a_sparse_file = true;
            return is_a_line(value).then_some(self);
        }
        match value_of(key)? {
            Value::Path if key == b"path" => {
                let names_a_folder = value.ends_with(b"/");
                (is_a_path(value) && self.names_a_folder.replace(names_a_folder).is_none())
                    .then_some(self)
            }
            Value::Path => (is_a_path(value) && !std::mem::replace(&mut self.names_a_link, true))
                .then_some(self),
            Value::Size => {
                let size = as_writers_state_it(value)?;
                self.size.replace(size).is_none().then_some(self)
            }
            Value::Line => is_a_line(value).then_some(self),
            Value::Bytes => Some(self),
        }
    }
}

pub fn known_long_name_is_a_folders(
    archive: &Object<'_>,
    data: ObjectWindow,
) -> Result<Option<bool>, InputError> {
    if data.length > LONGEST_PATH.saturating_add(1) {
        return Ok(None);
    }
    archive
        .work()
        .charge_bytes_within_the_budget(ByteWork::Decoded, data.length)?;
    let mut text = vec![0; usize::try_from(data.length).unwrap_or(0)];
    archive.read_at(data.offset, &mut text)?;
    let path = text.strip_suffix(&[0]).unwrap_or(&text);
    let is_known = !path.is_empty()
        && is_a_path_a_reader_can_open(path)
        && is_filled_with_zeros(archive, data)?;
    Ok(is_known.then(|| path.ends_with(b"/")))
}

pub fn is_a_list_of_a_folder(archive: &Object<'_>, data: ObjectWindow) -> Result<bool, InputError> {
    let mut at = data.offset;
    let mut piece = Vec::new();
    let mut next = InAList::AnItem;
    while at < data.end() {
        let read = data.end().saturating_sub(at).min(RECORDS_READ_AT_ONCE);
        archive
            .work()
            .charge_within_the_budget(read.div_ceil(BYTES_OF_A_LIST_FOR_A_UNIT))?;
        piece.clear();
        piece.resize(usize::try_from(blocks_for(read)).unwrap_or(0), 0);
        let (listed, _) = piece.split_at_mut(usize::try_from(read).unwrap_or(0));
        archive.read_at(at, listed)?;
        for byte in &*listed {
            next = match (next, *byte) {
                (InAList::AnItem | InAList::Zeros, 0) => InAList::Zeros,
                (InAList::AnItem, letter) if LETTERS_OF_ITEMS.contains(&letter) => InAList::AName,
                (InAList::AName, 0) => InAList::AnItem,
                (InAList::AName, _) => InAList::AName,
                (InAList::AnItem | InAList::Zeros, _) => return Ok(false),
            };
        }
        let (blocks, _) = piece.as_chunks::<BLOCK_BYTES>();
        if blocks.iter().any(states_data_by_its_numbers_alone) {
            return Ok(false);
        }
        at = at.saturating_add(read);
    }
    Ok(next != InAList::AName && is_filled_with_zeros(archive, data)?)
}

fn is_filled_with_zeros(archive: &Object<'_>, data: ObjectWindow) -> Result<bool, InputError> {
    let filled = data
        .offset
        .saturating_add(blocks_for(data.length))
        .min(archive.length())
        .saturating_sub(data.end());
    let mut fill = vec![0; usize::try_from(filled).unwrap_or(0)];
    archive.read_at(data.end(), &mut fill)?;
    Ok(fill.iter().all(|byte| *byte == 0))
}

fn key_and_value(record: &[u8]) -> Option<(&[u8], &[u8])> {
    let digits = record
        .iter()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    let (length, rest) = record.split_at_checked(digits)?;
    if length.first() == Some(&b'0') {
        return None;
    }
    let key_and_value = rest.strip_prefix(b" ")?.strip_suffix(b"\n")?;
    let equals = key_and_value.iter().position(|byte| *byte == b'=')?;
    let (key, value) = key_and_value.split_at_checked(equals)?;
    Some((key, value.strip_prefix(b"=")?))
}

fn value_of(key: &[u8]) -> Option<Value> {
    KEYS.iter()
        .find(|(known, _)| key == *known)
        .or_else(|| {
            STARTS_OF_KEYS
                .iter()
                .find(|(start, _)| key.starts_with(start))
        })
        .map(|(_, value)| *value)
        .or_else(|| is_of_a_vendor_no_reader_knows(key).then_some(Value::Bytes))
}

fn is_of_a_vendor_no_reader_knows(key: &[u8]) -> bool {
    let vendor = key.split(|byte| *byte == b'.').next().unwrap_or_default();
    vendor.first().is_some_and(u8::is_ascii_uppercase)
        && vendor.iter().all(|byte| {
            byte.is_ascii_uppercase() || byte.is_ascii_digit() || matches!(*byte, b'-' | b'_')
        })
        && key.len() > vendor.len().saturating_add(1)
        && !VENDORS_WHOSE_KEYS_READERS_KNOW.contains(&vendor)
}

fn as_writers_state_it(value: &[u8]) -> Option<u64> {
    let is_plain =
        value.iter().all(u8::is_ascii_digit) && (value == b"0" || value.first() != Some(&b'0'));
    is_plain
        .then(|| std::str::from_utf8(value).ok()?.parse().ok())
        .flatten()
}

fn is_a_path(value: &[u8]) -> bool {
    !value.is_empty() && is_a_line(value)
}

fn is_a_line(value: &[u8]) -> bool {
    !value.iter().any(|byte| matches!(*byte, 0 | b'\n'))
}
