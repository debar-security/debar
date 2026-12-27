use crate::module::ModuleError;
use crate::rtf::stored_native::{StoredNative, Writer};

const MAGIC_BYTES: usize = 8;
const LONGEST_CLASS_NAME: usize = 64;
const TOPIC_AND_ITEM_LENGTH_BYTES: usize = 8;
const COMPOUND_FILE_START: [u8; 2] = [0xd0, 0xcf];
const PACKAGE_CLASS_NAME: &[u8] = b"Package";

#[derive(Debug, Default)]
pub struct EmbeddedObjects {
    held_high_digit: Option<u8>,
    header: Header,
}

#[derive(Debug)]
enum Header {
    Magic { read: usize },
    ClassNameLength(LengthField),
    ClassName(ClassNameBeingRead),
    ClassNameTooLong,
    TopicAndItemLengths(ObjectClass),
    NativeSize(ObjectClass, LengthField),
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
struct ClassNameBeingRead {
    length: u32,
    read: u32,
    name: [u8; LONGEST_CLASS_NAME],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectClass {
    Package,
    Other,
}

#[derive(Debug)]
struct NativeBeingWritten {
    class: ObjectClass,
    declared: u32,
    still_to_come: u32,
    kind: Option<NativeKind>,
    stored: StoredNative,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeKind {
    Absent,
    Compound,
    Packaged(ObjectClass),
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
        let mut left = run;
        while let [first, rest @ ..] = left {
            if self.held_high_digit.is_none()
                && let Some((&[high, low], behind)) = left.split_first_chunk()
                && let (Some(high), Some(low)) = (hex_value(high), hex_value(low))
            {
                decoded.push(high.wrapping_shl(4) | low);
                left = behind;
                continue;
            }
            left = rest;
            let Some(digit) = hex_value(*first) else {
                continue;
            };
            match self.held_high_digit.take() {
                Some(high) => decoded.push(high.wrapping_shl(4) | digit),
                None => self.held_high_digit = Some(digit),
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
                    self.header = if usize::try_from(length)
                        .is_ok_and(|length| length <= LONGEST_CLASS_NAME)
                    {
                        Header::ClassName(ClassNameBeingRead {
                            length,
                            read: 0,
                            name: [0; LONGEST_CLASS_NAME],
                        })
                    } else {
                        writer.content_dropped();
                        Header::ClassNameTooLong
                    };
                }
            }
            Header::ClassName(class_name) => {
                if let Some(class) = class_name.read_from(left, taken) {
                    self.header = Header::TopicAndItemLengths(class);
                }
            }
            Header::ClassNameTooLong => *taken = taken.saturating_add(left.len()),
            Header::TopicAndItemLengths(class) => {
                if left.len() >= TOPIC_AND_ITEM_LENGTH_BYTES {
                    *taken = taken.saturating_add(TOPIC_AND_ITEM_LENGTH_BYTES);
                    self.header = Header::NativeSize(*class, LengthField::default());
                } else {
                    writer.content_dropped();
                    *taken = taken.saturating_add(left.len());
                }
            }
            Header::NativeSize(class, field) => {
                if let Some(declared) = field.read_from(left, taken) {
                    let native = NativeBeingWritten {
                        class: *class,
                        declared,
                        still_to_come: declared,
                        kind: None,
                        stored: writer.an_empty_native(),
                    };
                    if declared == 0 {
                        self.header = Header::default();
                        return Ok(Some(native.finished()));
                    }
                    self.header = Header::Native(native);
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
            | Header::ClassName(_)
            | Header::ClassNameTooLong
            | Header::TopicAndItemLengths(_)
            | Header::NativeSize(..) => None,
        }
    }

    pub fn finished(self) -> Option<FinishedObject> {
        match self.header {
            Header::Native(native) => Some(native.finished()),
            Header::Magic { .. }
            | Header::ClassNameLength(_)
            | Header::ClassName(_)
            | Header::ClassNameTooLong
            | Header::TopicAndItemLengths(_)
            | Header::NativeSize(..) => None,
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

impl ClassNameBeingRead {
    fn read_from(&mut self, left: &[u8], taken: &mut usize) -> Option<ObjectClass> {
        let wanted = usize::try_from(self.length.saturating_sub(self.read)).unwrap_or(usize::MAX);
        let now = left.get(..left.len().min(wanted)).unwrap_or_default();
        let at = usize::try_from(self.read).unwrap_or(usize::MAX);
        if let Some(into) = self
            .name
            .get_mut(at..)
            .and_then(|rest| rest.get_mut(..now.len()))
        {
            into.copy_from_slice(now);
        }
        self.read = self
            .read
            .saturating_add(u32::try_from(now.len()).unwrap_or(u32::MAX));
        *taken = taken.saturating_add(now.len());
        (self.read == self.length).then(|| self.class())
    }

    fn class(&self) -> ObjectClass {
        let read = usize::try_from(self.read).unwrap_or(usize::MAX);
        let name = self.name.get(..read).unwrap_or_default();
        let ending = name
            .iter()
            .rposition(|&byte| byte != 0)
            .map_or(0, |last| last.saturating_add(1));
        let without_its_ending = name.get(..ending).unwrap_or_default();
        if without_its_ending == PACKAGE_CLASS_NAME {
            ObjectClass::Package
        } else {
            ObjectClass::Other
        }
    }
}

impl NativeBeingWritten {
    fn write(
        &mut self,
        left: &[u8],
        taken: &mut usize,
        writer: &mut Writer<'_, '_>,
    ) -> Result<(), ModuleError> {
        let wanted = usize::try_from(self.still_to_come).unwrap_or(usize::MAX);
        let now = left.get(..wanted.min(left.len())).unwrap_or_default();
        if self.kind.is_none() {
            if left == COMPOUND_FILE_START.get(..1).unwrap_or_default() {
                writer.content_dropped();
            }
            self.kind = Some(if now.starts_with(&COMPOUND_FILE_START) {
                NativeKind::Compound
            } else {
                NativeKind::Packaged(self.class)
            });
        }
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
            kind: self.kind.unwrap_or(NativeKind::Absent),
            declared: self.declared,
            native: self.stored,
        }
    }
}

const NO_DIGIT: u8 = 16;
const VALUES_OF_DIGITS: [u8; 256] = values_of_digits();

const fn values_of_digits() -> [u8; 256] {
    let mut values = [NO_DIGIT; 256];
    let mut rest: &mut [u8] = &mut values;
    let mut byte = 0u8;
    while let Some((value, others)) = rest.split_first_mut() {
        *value = match byte {
            b'0'..=b'9' => byte.wrapping_sub(b'0'),
            b'a'..=b'f' => byte.wrapping_sub(b'a').wrapping_add(10),
            b'A'..=b'F' => byte.wrapping_sub(b'A').wrapping_add(10),
            _ => NO_DIGIT,
        };
        rest = others;
        byte = byte.wrapping_add(1);
    }
    values
}

fn hex_value(byte: u8) -> Option<u8> {
    let value = VALUES_OF_DIGITS.get(usize::from(byte)).copied()?;
    (value != NO_DIGIT).then_some(value)
}
