use debar_matching::{SetupWork, WorkMeter};

use crate::ole2::codepages::{
    Codepage, Decoding, LATIN_1, Losses, UTF_16_LITTLE_ENDIAN, to_utf8, work_of_converting,
};
use crate::ole2::directory::decoded_name;

const BANNER: &[u8] = b"REM VBA project extracted from Microsoft Office document\n\n";
const UNDECODABLE_STRING: &[u8] = b"<error decoding string>";
const MODULE_SOURCE_RULE: &[u8] = b"\nREM ##################################################\n";
const RECORD_HEADER_BYTES: usize = 6;
const ID_BYTES: usize = 2;
const LONGEST_PROJECT_NAME: usize = 128;
const LONGEST_DOCSTRING: usize = 2000;
const LONGEST_HELP_FILE_PATH: usize = 260;
const NAME_TERMINATOR_BYTES: usize = 2;
const TEXT_GIVEN_AT_ONCE: usize = 64 * 1024;

const SYSKIND: u16 = 0x0001;
const LCID: u16 = 0x0002;
const CODEPAGE: u16 = 0x0003;
const NAME: u16 = 0x0004;
const DOCSTRING: u16 = 0x0005;
const HELP_FILE_PATH: u16 = 0x0006;
const HELP_CONTEXT: u16 = 0x0007;
const LIBFLAGS: u16 = 0x0008;
const VERSION: u16 = 0x0009;
const MODULES: u16 = 0x000f;
const TERMINATOR: u16 = 0x0010;
const COOKIE: u16 = 0x0013;
const LCID_INVOKE: u16 = 0x0014;
const MODULE_NAME: u16 = 0x0019;
const MODULE_STREAM_NAME: u16 = 0x001a;
const MODULE_DOCSTRING: u16 = 0x001c;
const MODULE_HELP_CONTEXT: u16 = 0x001e;
const MODULE_PROCEDURAL: u16 = 0x0021;
const MODULE_CLASS: u16 = 0x0022;
const MODULE_READ_ONLY: u16 = 0x0025;
const MODULE_PRIVATE: u16 = 0x0028;
const MODULE_TERMINATOR: u16 = 0x002b;
const MODULE_COOKIE: u16 = 0x002c;
const MODULE_OFFSET: u16 = 0x0031;
const MODULE_STREAM_NAME_UNICODE: u16 = 0x0032;
const HELP_FILE_PATH_2: u16 = 0x003d;
const DOCSTRING_UNICODE: u16 = 0x0040;
const MODULE_NAME_UNICODE: u16 = 0x0047;
const MODULE_DOCSTRING_UNICODE: u16 = 0x0048;
const CONSTANTS: u16 = 0x000c;
const REGISTERED_REFERENCE: u16 = 0x000d;
const PROJECT_REFERENCE: u16 = 0x000e;
const REFERENCE_NAME: u16 = 0x0016;
const CONTROL_REFERENCE: u16 = 0x002f;
const CONTROL_REFERENCE_EXTENDED: u16 = 0x0030;
const ORIGINAL_REFERENCE: u16 = 0x0033;
const CONSTANTS_UNICODE: u16 = 0x003c;
const REFERENCE_NAME_UNICODE: u16 = 0x003e;
const COMPATIBLE_VERSION: u16 = 0x004a;
const ONE_RECORD_READ: SetupWork = SetupWork::DocumentWalk {
    objects_read: 0,
    bytes_examined: 2,
    searches: 0,
};

const SYSKIND_NAMES: [&str; 4] = [
    "Windows 16 bit",
    "Windows 32 bit",
    "Macintosh",
    "Windows 64 bit",
];

pub enum ProjectSegment {
    Text(Vec<u8>),
    Source(ModuleSource),
}

pub struct ModuleSource {
    pub stream_name: String,
    pub offset: u32,
    pub codepage: Codepage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectUnread {
    Damaged,
    WithoutUnicodeModuleNames,
}

pub struct ProjectText<'d> {
    writer: Writer<'d>,
    ended: bool,
}

impl<'d> ProjectText<'d> {
    pub fn of(dir: &'d [u8], decoding: Decoding, work: WorkMeter) -> Self {
        Self {
            writer: Writer {
                records: Records { bytes: dir, at: 0 },
                text: BANNER.to_vec(),
                source: None,
                codepage: LATIN_1,
                decoding,
                losses: Losses::default(),
                unread: ProjectUnread::Damaged,
                work,
                modules_declared: 0,
                modules_read: 0,
                holds_records_not_read: false,
            },
            ended: false,
        }
    }

    pub const fn losses(&self) -> Losses {
        self.writer.losses
    }

    pub const fn may_hold_a_module_not_read(&self) -> bool {
        self.writer.modules_read < self.writer.modules_declared
            || self.writer.holds_records_not_read
    }

    pub fn next_segment(&mut self) -> Result<Option<ProjectSegment>, ProjectUnread> {
        if let Some(source) = self.writer.source.take() {
            return Ok(Some(ProjectSegment::Source(source)));
        }
        if !self.ended {
            match self.writer.project() {
                Written::PartWay => {}
                Written::ToTheEnd => self.ended = true,
                Written::NoFurther => return Err(self.writer.unread),
            }
        }
        let text = std::mem::take(&mut self.writer.text);
        Ok((!text.is_empty()).then_some(ProjectSegment::Text(text)))
    }
}

enum Written {
    PartWay,
    ToTheEnd,
    NoFurther,
}

struct Records<'d> {
    bytes: &'d [u8],
    at: usize,
}

struct Record<'d> {
    id: u16,
    data: &'d [u8],
}

impl<'d> Records<'d> {
    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.at)
    }

    fn u16_at(&self, at: usize) -> Option<u16> {
        let bytes = self.bytes.get(at..at.checked_add(2)?)?;
        Some(u16::from_le_bytes([*bytes.first()?, *bytes.get(1)?]))
    }

    fn u32_at(&self, at: usize) -> Option<u32> {
        let bytes = self.bytes.get(at..at.checked_add(4)?)?;
        Some(u32::from_le_bytes(bytes.try_into().ok()?))
    }

    fn peek_id(&self) -> Option<u16> {
        self.u16_at(self.at)
    }

    fn holds_next_a_whole(&self, id: u16) -> bool {
        let mut ahead = Records { ..*self };
        ahead.next().is_some_and(|record| record.id == id)
    }

    fn next(&mut self) -> Option<Record<'d>> {
        if self.remaining() < RECORD_HEADER_BYTES {
            return None;
        }
        let id = self.u16_at(self.at)?;
        let size = usize::try_from(self.u32_at(self.at.checked_add(ID_BYTES)?)?).ok()?;
        let start = self.at.checked_add(RECORD_HEADER_BYTES)?;
        let data = self.bytes.get(start..start.checked_add(size)?)?;
        self.at = start.saturating_add(size);
        Some(Record { id, data })
    }

    fn take(&mut self, length: usize) -> Option<&'d [u8]> {
        let taken = self.bytes.get(self.at..self.at.checked_add(length)?)?;
        self.at = self.at.saturating_add(length);
        Some(taken)
    }

    fn following(&self, length: usize) -> Option<&'d [u8]> {
        let start = self.at.checked_sub(length)?;
        self.bytes
            .get(start..self.at.checked_add(NAME_TERMINATOR_BYTES)?)
    }
}

struct Writer<'d> {
    records: Records<'d>,
    text: Vec<u8>,
    source: Option<ModuleSource>,
    codepage: Codepage,
    decoding: Decoding,
    losses: Losses,
    unread: ProjectUnread,
    work: WorkMeter,
    modules_declared: u64,
    modules_read: u64,
    holds_records_not_read: bool,
}

impl<'d> Writer<'d> {
    fn project(&mut self) -> Written {
        while self.records.remaining() > 0 {
            if self.source.is_some() || self.text.len() >= TEXT_GIVEN_AT_ONCE {
                return Written::PartWay;
            }
            if self.work.ran_out() {
                return Written::NoFurther;
            }
            self.work.charge_setup(ONE_RECORD_READ);
            let Some(record) = self.records.next() else {
                return Written::NoFurther;
            };
            let written = match record.id {
                SYSKIND => self.syskind(record.data),
                LCID => self.hex_line(b"REM PROJECTLCID: ", record.data, 4, 8),
                LCID_INVOKE => self.hex_line(b"REM PROJECTLCIDINVOKE: ", record.data, 4, 8),
                CODEPAGE => self.codepage(record.data),
                NAME => {
                    self.string_line(b"REM PROJECTNAME: ", record.data, 1, LONGEST_PROJECT_NAME)
                }
                DOCSTRING => {
                    self.string_line(b"REM PROJECTDOCSTRING: ", record.data, 0, LONGEST_DOCSTRING)
                }
                DOCSTRING_UNICODE => self.unicode_line(record.data),
                HELP_FILE_PATH => self.help_file_paths(record.data),
                HELP_CONTEXT => self.hex_line(b"REM PROJECTHELPCONTEXT: ", record.data, 4, 4),
                LIBFLAGS => self.hex_line(b"REM PROJECTLIBFLAGS: ", record.data, 4, 4),
                VERSION => self.version(record.data),
                MODULES => self.modules_declared(record.data),
                COOKIE => self.hex_line(b"REM PROJECTCOOKIE: ", record.data, 2, 4),
                MODULE_NAME => self.module(record.data),
                TERMINATOR => {
                    self.holds_records_not_read |= self.holds_more_than_padding();
                    return Written::ToTheEnd;
                }
                CONSTANTS
                | REGISTERED_REFERENCE
                | PROJECT_REFERENCE
                | REFERENCE_NAME
                | CONTROL_REFERENCE
                | CONTROL_REFERENCE_EXTENDED
                | ORIGINAL_REFERENCE
                | CONSTANTS_UNICODE
                | REFERENCE_NAME_UNICODE
                | COMPATIBLE_VERSION => true,
                _ => {
                    self.holds_records_not_read = true;
                    true
                }
            };
            if !written {
                return Written::NoFurther;
            }
        }
        if self.source.is_some() {
            Written::PartWay
        } else {
            self.holds_records_not_read = true;
            Written::ToTheEnd
        }
    }

    fn holds_more_than_padding(&self) -> bool {
        let left = self
            .records
            .bytes
            .get(self.records.at..)
            .unwrap_or_default();
        self.work.charge_setup(SetupWork::TextConverted {
            ascii: left.len(),
            others: 0,
        });
        left.iter().any(|byte| *byte != 0)
    }

    fn syskind(&mut self, data: &[u8]) -> bool {
        let Some(kind) = exact_u32(data) else {
            return false;
        };
        self.text.extend_from_slice(b"REM PROJECTSYSKIND: ");
        match SYSKIND_NAMES.get(usize::try_from(kind).unwrap_or(usize::MAX)) {
            Some(name) => self.text.extend_from_slice(name.as_bytes()),
            None => self
                .text
                .extend_from_slice(format!("Unknown (0x{kind:x})").as_bytes()),
        }
        self.text.push(b'\n');
        true
    }

    fn hex_line(&mut self, prefix: &[u8], data: &[u8], size: usize, digits: usize) -> bool {
        let Some(value) = exact_number(data, size) else {
            return false;
        };
        self.text.extend_from_slice(prefix);
        self.text
            .extend_from_slice(format!("0x{value:0digits$x}\n").as_bytes());
        true
    }

    fn decimal_line(&mut self, prefix: &[u8], data: &[u8]) -> bool {
        let Some(value) = exact_number(data, 2) else {
            return false;
        };
        self.text.extend_from_slice(prefix);
        self.text.extend_from_slice(format!("{value}\n").as_bytes());
        true
    }

    fn modules_declared(&mut self, data: &[u8]) -> bool {
        if let Some(count) = exact_number(data, 2) {
            self.modules_declared = self.modules_declared.max(count);
        }
        self.decimal_line(b"REM PROJECTMODULES: ", data)
    }

    fn codepage(&mut self, data: &[u8]) -> bool {
        let Some(value) = exact_number(data, 2) else {
            return false;
        };
        self.codepage = Codepage(u16::try_from(value).unwrap_or(0));
        self.text
            .extend_from_slice(format!("REM PROJECTCODEPAGE: 0x{value:04x}\n").as_bytes());
        true
    }

    fn string_line(&mut self, prefix: &[u8], data: &[u8], shortest: usize, longest: usize) -> bool {
        if data.len() < shortest || data.len() > longest {
            return false;
        }
        self.text.extend_from_slice(prefix);
        self.converted(data);
        self.text.push(b'\n');
        true
    }

    fn unicode_line(&mut self, data: &[u8]) -> bool {
        if data.len() % 2 == 1 {
            return false;
        }
        self.text
            .extend_from_slice(b"REM PROJECTDOCSTRINGUNICODE: ");
        self.unicode_converted(data);
        self.text.push(b'\n');
        true
    }

    fn help_file_paths(&mut self, first: &[u8]) -> bool {
        if first.len() > LONGEST_HELP_FILE_PATH {
            return false;
        }
        self.text.extend_from_slice(b"REM PROJECTHELPFILEPATH: ");
        self.converted(first);
        self.text.push(b'\n');
        let Some(next_id) = self.records.peek_id() else {
            return false;
        };
        if next_id != HELP_FILE_PATH_2 {
            self.text.extend_from_slice(
                b"REM WARNING: PROJECTHELPFILEPATH is not followed by PROJECTHELPFILEPATH2\n",
            );
            return true;
        }
        let Some(second) = self.records.next() else {
            return false;
        };
        if second.data.len() > LONGEST_HELP_FILE_PATH {
            return false;
        }
        if second.data.len() != first.len() {
            self.text.extend_from_slice(
                b"REM WARNING: PROJECTHELPFILEPATH and PROJECTHELPFILEPATH2 record sizes differ\n",
            );
        } else if second.data != first {
            self.text.extend_from_slice(
                b"REM WARNING: PROJECTHELPFILEPATH and PROJECTHELPFILEPATH2 contents differ\n",
            );
        }
        self.text.extend_from_slice(b"REM PROJECTHELPFILEPATH2: ");
        self.unicode_converted(second.data);
        self.text.push(b'\n');
        true
    }

    fn version(&mut self, data: &[u8]) -> bool {
        if data.len() != 4 {
            return false;
        }
        let Some(major) = exact_u32(data) else {
            return false;
        };
        let Some(minor) = self.records.take(2) else {
            return false;
        };
        let minor = u16::from_le_bytes([
            minor.first().copied().unwrap_or(0),
            minor.get(1).copied().unwrap_or(0),
        ]);
        self.text
            .extend_from_slice(format!("REM PROJECTVERSION: {major}.{minor}\n").as_bytes());
        true
    }

    fn module(&mut self, name: &'d [u8]) -> bool {
        self.text.extend_from_slice(b"\n\nREM MODULENAME: ");
        let name_text = self.converted(name);
        if self.records.holds_next_a_whole(MODULE_STREAM_NAME) {
            self.unread = ProjectUnread::WithoutUnicodeModuleNames;
            return false;
        }
        let Some(unicode) = self.sub_record(MODULE_NAME_UNICODE) else {
            return false;
        };
        self.paired_unicode(
            b"\nREM MODULENAMEUNICODE: ",
            unicode,
            name_text.as_deref(),
            b"\nREM WARNING: MODULENAME and MODULENAMEUNICODE differ",
        );
        let Some(stream_name) = self.sub_record(MODULE_STREAM_NAME) else {
            return false;
        };
        self.text.extend_from_slice(b"\nREM MODULESTREAMNAME: ");
        let stream_name_text = self.converted(stream_name);
        let Some(stream_unicode) = self.sub_record(MODULE_STREAM_NAME_UNICODE) else {
            return false;
        };
        let Some(lookup) = self
            .records
            .following(stream_unicode.len())
            .and_then(|bytes| {
                let size =
                    u16::try_from(stream_unicode.len().checked_add(NAME_TERMINATOR_BYTES)?).ok()?;
                decoded_name(bytes, size)
            })
        else {
            return false;
        };
        self.paired_unicode(
            b"\nREM MODULESTREAMNAMEUNICODE: ",
            stream_unicode,
            stream_name_text.as_deref(),
            b"\nREM WARNING: MODULESTREAMNAME and MODULESTREAMNAMEUNICODE differ",
        );
        let Some(docstring) = self.sub_record(MODULE_DOCSTRING) else {
            return false;
        };
        self.text.extend_from_slice(b"\nREM MODULEDOCSTRING: ");
        let docstring_text = self.converted(docstring);
        let Some(docstring_unicode) = self.sub_record(MODULE_DOCSTRING_UNICODE) else {
            return false;
        };
        self.paired_unicode(
            b"\nREM MODULEDOCSTRINGUNICODE: ",
            docstring_unicode,
            docstring_text.as_deref(),
            b"\nREM WARNING: MODULEDOCSTRING and MODULEDOCSTRINGUNICODE differ",
        );
        let Some(offset) = self.sub_record(MODULE_OFFSET).and_then(exact_u32) else {
            return false;
        };
        self.text
            .extend_from_slice(format!("\nREM MODULEOFFSET: 0x{offset:08x}").as_bytes());
        let Some(help) = self.sub_record(MODULE_HELP_CONTEXT).and_then(exact_u32) else {
            return false;
        };
        self.text
            .extend_from_slice(format!("\nREM MODULEHELPCONTEXT: 0x{help:08x}").as_bytes());
        let Some(cookie) = self
            .sub_record(MODULE_COOKIE)
            .and_then(|data| exact_number(data, 2))
        else {
            return false;
        };
        self.text
            .extend_from_slice(format!("\nREM MODULECOOKIE: 0x{cookie:04x}").as_bytes());
        if !self.module_type() || !self.module_flags_and_end() {
            return false;
        }
        self.modules_read = self.modules_read.saturating_add(1);
        self.source = Some(ModuleSource {
            stream_name: lookup,
            offset,
            codepage: self.codepage,
        });
        true
    }

    fn module_type(&mut self) -> bool {
        let Some(id) = self.records.peek_id() else {
            return false;
        };
        let written: &[u8] = match id {
            MODULE_PROCEDURAL => b"\nREM MODULETYPE: Procedural",
            MODULE_CLASS => b"\nREM MODULETYPE: Class",
            _ => return false,
        };
        if !self.sub_record(id).is_some_and(<[u8]>::is_empty) {
            return false;
        }
        self.text.extend_from_slice(written);
        true
    }

    fn module_flags_and_end(&mut self) -> bool {
        for (id, written) in [
            (MODULE_READ_ONLY, b"\nREM MODULEREADONLY".as_slice()),
            (MODULE_PRIVATE, b"\nREM MODULEPRIVATE".as_slice()),
        ] {
            if self.records.peek_id() == Some(id) {
                if !self.sub_record(id).is_some_and(<[u8]>::is_empty) {
                    return false;
                }
                self.text.extend_from_slice(written);
            }
        }
        if !self
            .sub_record(MODULE_TERMINATOR)
            .is_some_and(<[u8]>::is_empty)
        {
            return false;
        }
        self.text.extend_from_slice(MODULE_SOURCE_RULE);
        true
    }

    fn sub_record(&mut self, id: u16) -> Option<&'d [u8]> {
        if self.records.peek_id() != Some(id) {
            return None;
        }
        self.records.next().map(|record| record.data)
    }

    fn paired_unicode(
        &mut self,
        prefix: &[u8],
        unicode: &[u8],
        single_byte: Option<&[u8]>,
        warning: &[u8],
    ) {
        self.text.extend_from_slice(prefix);
        let converted = self.unicode_converted(unicode);
        if let (Some(single_byte), Some(converted)) = (single_byte, converted)
            && single_byte != converted.as_slice()
        {
            self.text.extend_from_slice(warning);
        }
    }

    fn converted(&mut self, data: &[u8]) -> Option<Vec<u8>> {
        self.work
            .charge_setup(work_of_converting(data, self.codepage));
        if self.work.ran_out() {
            return None;
        }
        let (converted, losses) = to_utf8(data, self.codepage, self.decoding);
        self.losses = self.losses.and(losses);
        self.write_converted(data, converted)
    }

    fn unicode_converted(&mut self, data: &[u8]) -> Option<Vec<u8>> {
        self.work
            .charge_setup(work_of_converting(data, UTF_16_LITTLE_ENDIAN));
        if self.work.ran_out() {
            return None;
        }
        let (converted, _) = to_utf8(data, UTF_16_LITTLE_ENDIAN, Decoding::AsTheReference);
        self.write_converted(data, converted)
    }

    fn write_converted(&mut self, data: &[u8], converted: Option<Vec<u8>>) -> Option<Vec<u8>> {
        if data.is_empty() {
            return None;
        }
        self.text
            .extend_from_slice(converted.as_deref().unwrap_or(UNDECODABLE_STRING));
        converted
    }
}

fn exact_u32(data: &[u8]) -> Option<u32> {
    Some(u32::from_le_bytes(data.try_into().ok()?))
}

fn exact_number(data: &[u8], size: usize) -> Option<u64> {
    if data.len() != size {
        return None;
    }
    match size {
        2 => Some(u64::from(u16::from_le_bytes(data.try_into().ok()?))),
        4 => Some(u64::from(u32::from_le_bytes(data.try_into().ok()?))),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use debar_matching::WorkMeter;

    use super::ProjectText;
    use crate::ole2::codepages::Decoding;

    fn read_through(records: &[u8]) -> (ProjectText<'_>, WorkMeter) {
        let work = WorkMeter::unlimited();
        let mut text = ProjectText::of(records, Decoding::AsTheReference, work.clone());
        while let Ok(Some(_)) = text.next_segment() {}
        (text, work)
    }

    fn a_record_then_the_end(id: u16, after: &[u8]) -> Vec<u8> {
        let empty = |id: u16| [&id.to_le_bytes()[..], &[0; 4]].concat();
        [&empty(id)[..], &empty(0x10), after].concat()
    }

    #[test]
    fn a_record_the_format_gives_and_padding_after_the_last_hide_no_module() {
        for id in [
            0x000cu16, 0x000d, 0x000e, 0x0016, 0x002f, 0x0030, 0x0033, 0x003c, 0x003e, 0x004a,
        ] {
            let records = a_record_then_the_end(id, b"");
            assert!(
                !read_through(&records).0.may_hold_a_module_not_read(),
                "{id:#06x}"
            );
        }
        for id in [0x000bu16, 0x0017, 0x0034, 0x004b, 0x0099, 0x0119] {
            let records = a_record_then_the_end(id, b"");
            assert!(
                read_through(&records).0.may_hold_a_module_not_read(),
                "{id:#06x}"
            );
        }
        for (after, hides) in [(&b"\0\0\0\0"[..], false), (b"\0\0\0\x01", true)] {
            let records = a_record_then_the_end(0x0016, after);
            assert_eq!(
                read_through(&records).0.may_hold_a_module_not_read(),
                hides,
                "{after:?} after the last record"
            );
        }
    }

    #[test]
    fn every_record_is_charged_for_even_one_that_is_skipped() {
        const RECORDS: u64 = 1_000;
        const INSTRUCTIONS_FOR_A_RECORD: u64 = 100;
        for id in [0x16u8, 0x99] {
            let records = [id, 0, 0, 0, 0, 0].repeat(usize::try_from(RECORDS).unwrap_or(0));
            let spent = read_through(&records).1.spent();
            assert!(
                spent >= RECORDS * INSTRUCTIONS_FOR_A_RECORD / 35,
                "{spent} units for {RECORDS} records"
            );
        }
    }

    #[test]
    fn every_name_is_charged_for_even_an_empty_one() {
        const NAMES: u64 = 1_000;
        const INSTRUCTIONS_FOR_A_NAME: u64 = 1_500;
        for name in [[5u8, 0, 0, 0, 0, 0], [0x40, 0, 0, 0, 0, 0]] {
            let work = WorkMeter::unlimited();
            let records = name.repeat(usize::try_from(NAMES).unwrap_or(0));
            let mut text = ProjectText::of(&records, Decoding::AsTheReference, work.clone());
            while let Ok(Some(_)) = text.next_segment() {}
            assert!(
                work.spent() >= NAMES * INSTRUCTIONS_FOR_A_NAME / 35,
                "{} units for {NAMES} names",
                work.spent()
            );
        }
    }
}
