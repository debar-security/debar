use crate::module::ModuleError;
use crate::rtf::stored_native::{StoredNative, Writer};

const MAGIC_BYTES: usize = 8;
const LONGEST_CLASS_NAME: u32 = 64;
const TOPIC_AND_ITEM_LENGTH_BYTES: usize = 8;
const COMPOUND_FILE_START: [u8; 2] = [0xd0, 0xcf];

#[derive(Debug, Default)]
pub struct EmbeddedObjects {
    held_high_digit: Option<u8>,
    header: Header,
}

#[derive(Debug)]
enum Header {
    Magic { read: usize },
    ClassNameLength(LengthField),
    ClassName { length: u32, read: u32 },
    ClassNameTooLong,
    TopicAndItemLengths,
    NativeSize(LengthField),
    Native(NativeBeingWritten),
}

impl Default for Header {
    fn default() -> Self {
        Self::Magic { read: 0 }
    }
}

#[derive(Debug, Default)]
struct LengthField {
    bytes: [u8; 4],
    read: usize,
}

#[derive(Debug)]
struct NativeBeingWritten {
    declared: u32,
    still_to_come: u32,
    kind: Option<NativeKind>,
    stored: StoredNative,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeKind {
    Compound,
    Packaged,
}

#[derive(Debug)]
pub struct FinishedObject {
    pub kind: NativeKind,
    pub declared: u32,
    pub native: StoredNative,
}

pub enum Progress {
    Finished(FinishedObject),
    RunUsedUp,
}

impl EmbeddedObjects {
    pub fn decode_run(&mut self, run: &[u8], decoded: &mut Vec<u8>) {
        decoded.clear();
        let mut digits = run.iter().filter_map(|&byte| hex_value(byte));
        if let Some(high) = self.held_high_digit {
            let Some(low) = digits.next() else {
                return;
            };
            decoded.push(high.wrapping_shl(4) | low);
            self.held_high_digit = None;
        }
        while let Some(high) = digits.next() {
            match digits.next() {
                Some(low) => decoded.push(high.wrapping_shl(4) | low),
                None => self.held_high_digit = Some(high),
            }
        }
    }

    pub fn take(
        &mut self,
        run: &[u8],
        taken: &mut usize,
        writer: &mut Writer<'_, '_>,
    ) -> Result<Progress, ModuleError> {
        while let Some(left) = run.get(*taken..).filter(|left| !left.is_empty()) {
            if let Some(finished) = self.take_from(left, taken, writer)? {
                return Ok(Progress::Finished(finished));
            }
        }
        Ok(Progress::RunUsedUp)
    }

    fn take_from(
        &mut self,
        left: &[u8],
        taken: &mut usize,
        writer: &mut Writer<'_, '_>,
    ) -> Result<Option<FinishedObject>, ModuleError> {
        match &mut self.header {
            Header::Magic { read } => {
                let now = left.len().min(MAGIC_BYTES.saturating_sub(*read));
                *read = read.saturating_add(now);
                *taken = taken.saturating_add(now);
                if *read == MAGIC_BYTES {
                    self.header = Header::ClassNameLength(LengthField::default());
                }
            }
            Header::ClassNameLength(field) => {
                if let Some(length) = field.read_from(left, taken) {
                    self.header = if length > LONGEST_CLASS_NAME {
                        writer.content_dropped();
                        Header::ClassNameTooLong
                    } else {
                        Header::ClassName { length, read: 0 }
                    };
                }
            }
            Header::ClassName { length, read } => {
                let wanted = usize::try_from(length.saturating_sub(*read)).unwrap_or(usize::MAX);
                let now = left.len().min(wanted);
                *read = read.saturating_add(u32::try_from(now).unwrap_or(u32::MAX));
                *taken = taken.saturating_add(now);
                if *read == *length {
                    self.header = Header::TopicAndItemLengths;
                }
            }
            Header::ClassNameTooLong => *taken = taken.saturating_add(left.len()),
            Header::TopicAndItemLengths => {
                if left.len() >= TOPIC_AND_ITEM_LENGTH_BYTES {
                    *taken = taken.saturating_add(TOPIC_AND_ITEM_LENGTH_BYTES);
                    self.header = Header::NativeSize(LengthField::default());
                } else {
                    writer.content_dropped();
                    *taken = taken.saturating_add(left.len());
                }
            }
            Header::NativeSize(field) => {
                if let Some(declared) = field.read_from(left, taken) {
                    self.header = Header::Native(NativeBeingWritten {
                        declared,
                        still_to_come: declared,
                        kind: None,
                        stored: StoredNative::default(),
                    });
                }
            }
            Header::Native(native) => {
                native.write(left, taken, writer)?;
                if native.still_to_come == 0 {
                    let Header::Native(native) = std::mem::take(&mut self.header) else {
                        return Ok(None);
                    };
                    return Ok(Some(native.finished()));
                }
            }
        }
        Ok(None)
    }

    pub fn stored_native(&mut self) -> Option<&mut StoredNative> {
        match &mut self.header {
            Header::Native(native) => Some(&mut native.stored),
            Header::Magic { .. }
            | Header::ClassNameLength(_)
            | Header::ClassName { .. }
            | Header::ClassNameTooLong
            | Header::TopicAndItemLengths
            | Header::NativeSize(_) => None,
        }
    }

    pub fn finished(self) -> Option<FinishedObject> {
        match self.header {
            Header::Native(native) => Some(native.finished()),
            Header::Magic { .. }
            | Header::ClassNameLength(_)
            | Header::ClassName { .. }
            | Header::ClassNameTooLong
            | Header::TopicAndItemLengths
            | Header::NativeSize(_) => None,
        }
    }
}

impl LengthField {
    fn read_from(&mut self, left: &[u8], taken: &mut usize) -> Option<u32> {
        let unread = self.bytes.get_mut(self.read..).unwrap_or_default();
        let now = unread.len().min(left.len());
        for (into, &byte) in unread.iter_mut().zip(left) {
            *into = byte;
        }
        self.read = self.read.saturating_add(now);
        *taken = taken.saturating_add(now);
        (self.read == self.bytes.len()).then(|| u32::from_le_bytes(self.bytes))
    }
}

impl NativeBeingWritten {
    fn write(
        &mut self,
        left: &[u8],
        taken: &mut usize,
        writer: &mut Writer<'_, '_>,
    ) -> Result<(), ModuleError> {
        if self.kind.is_none() {
            if left == COMPOUND_FILE_START.get(..1).unwrap_or_default() {
                writer.content_dropped();
            }
            self.kind = Some(if left.starts_with(&COMPOUND_FILE_START) {
                NativeKind::Compound
            } else {
                NativeKind::Packaged
            });
        }
        let wanted = usize::try_from(self.still_to_come).unwrap_or(usize::MAX);
        let now = left.get(..wanted.min(left.len())).unwrap_or_default();
        self.stored.write(now, writer)?;
        self.still_to_come = self
            .still_to_come
            .saturating_sub(u32::try_from(now.len()).unwrap_or(u32::MAX));
        *taken = taken.saturating_add(now.len());
        Ok(())
    }

    fn finished(mut self) -> FinishedObject {
        self.stored.close_the_open_piece();
        FinishedObject {
            kind: self.kind.unwrap_or(NativeKind::Compound),
            declared: self.declared,
            native: self.stored,
        }
    }
}

fn hex_value(byte: u8) -> Option<u8> {
    char::from(byte)
        .to_digit(16)
        .and_then(|value| u8::try_from(value).ok())
}
