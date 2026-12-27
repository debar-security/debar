mod ordinal_names;

use debar_matching::{
    DigestNeed, DigestsInProgress, ImportWork, ObjectDigests, SetupWork, WorkMeter,
};
use debar_platform::input::{InputError, ObjectBytes};

use crate::executable_layout::address_index::AddressIndex;
use crate::executable_layout::version_information::AddressMap;
use crate::executable_layout::windows_executable::import_table;
use crate::little_endian::Fields;
use ordinal_names::{OLE_AUTOMATION, WINSOCK};

pub const DEFAULT_MOST_EXECUTABLE_IMPORTS: u64 = 262_144;
const LIBRARY_BYTES: u64 = 20;
const LIBRARY_NAME_AT: usize = 12;
const LIBRARY_ADDRESSES_AT: usize = 16;
const MOST_LIBRARIES: usize = 1024;
const FUNCTION_BYTES: u64 = 4;
const BY_ORDINAL: u32 = 0x8000_0000;
const HINT_BYTES: u64 = 2;
const LONGEST_NAME: u64 = 256;
const LIBRARY_EXTENSIONS: [&[u8]; 3] = [b".ocx", b".sys", b".dll"];
const WINSOCK_LIBRARIES: [&[u8]; 2] = [b"ws2_32.dll", b"wsock32.dll"];
const OLE_AUTOMATION_LIBRARY: &[u8] = b"oleaut32.dll";
const WINDOW_BYTES: u64 = 4096;
const TEXT_DIGESTED_AT_ONCE: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportsWanted {
    pub digests: DigestNeed,
    pub most_functions: u64,
}

impl ImportsWanted {
    pub const NONE: Self = Self {
        digests: DigestNeed {
            md5: false,
            sha1: false,
            sha256: false,
        },
        most_functions: DEFAULT_MOST_EXECUTABLE_IMPORTS,
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportsDigested {
    pub text_length: u64,
    pub digests: ObjectDigests,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutableImports {
    Digested(ImportsDigested),
    MoreThanTheMost,
    NoReadableTable,
}

pub fn executable_imports(
    object: &dyn ObjectBytes,
    work: &WorkMeter,
    wanted: ImportsWanted,
) -> Result<ExecutableImports, InputError> {
    let Some(table) = import_table(object)? else {
        return Ok(ExecutableImports::NoReadableTable);
    };
    let mut libraries = Window::of(object, work);
    let mut imports = ImportsRead {
        addresses: &table.addresses,
        object_length: object.length(),
        functions: Window::of(object, work),
        names: Window::of(object, work),
        work,
        functions_left: wanted.most_functions,
        text: ImportText::new(wanted.digests, work),
    };
    let mut at = table.at;
    let mut left = table.bytes;
    for _ in 0..MOST_LIBRARIES {
        if left <= LIBRARY_BYTES {
            break;
        }
        let Some(library) = libraries.bytes(at, LIBRARY_BYTES)? else {
            break;
        };
        let library = Library::of(library);
        if library.name == 0 {
            break;
        }
        match imports.library_read(&library)? {
            LibraryRead::Whole => {}
            LibraryRead::Broken => return Ok(ExecutableImports::NoReadableTable),
            LibraryRead::PastTheMostFunctions => return Ok(ExecutableImports::MoreThanTheMost),
        }
        at = at.saturating_add(LIBRARY_BYTES);
        left = left.saturating_sub(LIBRARY_BYTES);
    }
    imports.text.finished().map(ExecutableImports::Digested)
}

struct Library {
    names: u32,
    name: u32,
    addresses: u32,
}

impl Library {
    fn of(bytes: &[u8]) -> Self {
        let fields = Fields::of(bytes);
        Self {
            names: fields.u32_at(0),
            name: fields.u32_at(LIBRARY_NAME_AT),
            addresses: fields.u32_at(LIBRARY_ADDRESSES_AT),
        }
    }
}

enum LibraryRead {
    Whole,
    Broken,
    PastTheMostFunctions,
}

struct ImportsRead<'t, 'o> {
    addresses: &'t AddressIndex,
    object_length: u64,
    functions: Window<'o>,
    names: Window<'o>,
    work: &'t WorkMeter,
    functions_left: u64,
    text: ImportText,
}

impl ImportsRead<'_, '_> {
    fn library_read(&mut self, library: &Library) -> Result<LibraryRead, InputError> {
        let Some(name) = self.library_name(library)? else {
            return Ok(LibraryRead::Broken);
        };
        let Some(functions_at) = self.functions_at(library) else {
            return Ok(LibraryRead::Broken);
        };
        let ordinals = names_of_ordinals(&name);
        let shown = shown_library_name(&name).to_ascii_lowercase();
        let mut at = u64::from(functions_at);
        while let Some(function) = self.functions.bytes(at, FUNCTION_BYTES)? {
            let function = Fields::of(function).u32_at(0);
            if function == 0 {
                break;
            }
            let Some(left) = self.functions_left.checked_sub(1) else {
                return Ok(LibraryRead::PastTheMostFunctions);
            };
            self.functions_left = left;
            at = at.saturating_add(FUNCTION_BYTES);
            self.work
                .charge_setup_within_the_budget(SetupWork::ExecutableImports(ImportWork::Listed))?;
            if function & BY_ORDINAL != 0 {
                let ordinal = u16::try_from(function & u32::from(u16::MAX)).unwrap_or(u16::MAX);
                match name_of_ordinal(ordinals, ordinal) {
                    Some(name) => self.text.push(&shown, name.as_bytes())?,
                    None => self.text.push(&shown, format!("ord{ordinal}").as_bytes())?,
                }
                continue;
            }
            let hint_at = u64::from(self.addresses.file_offset(function).unwrap_or(0));
            if self.object_length.saturating_sub(hint_at) < LONGEST_NAME.saturating_add(HINT_BYTES)
            {
                continue;
            }
            let Some(name) = self
                .names
                .bytes(hint_at.saturating_add(HINT_BYTES), LONGEST_NAME)?
                .map(up_to_a_zero)
            else {
                continue;
            };
            if !name.iter().copied().all(may_stand_in_a_function_name) {
                return Ok(LibraryRead::Broken);
            }
            self.text.push(&shown, name)?;
        }
        Ok(LibraryRead::Whole)
    }

    fn library_name(&mut self, library: &Library) -> Result<Option<Vec<u8>>, InputError> {
        self.work
            .charge_setup_within_the_budget(SetupWork::ExecutableImports(ImportWork::Listed))?;
        let Some(at) = self.addresses.file_offset(library.name).map(u64::from) else {
            return Ok(None);
        };
        let length = self.object_length.saturating_sub(at).min(LONGEST_NAME);
        if length == 0 {
            return Ok(None);
        }
        let Some(name) = self.names.bytes(at, length)?.map(up_to_a_zero) else {
            return Ok(None);
        };
        self.work
            .charge_setup_within_the_budget(SetupWork::ExecutableImports(
                ImportWork::LibraryName { bytes: name.len() },
            ))?;
        Ok(Some(name.to_vec()))
    }

    fn functions_at(&self, library: &Library) -> Option<u32> {
        (library.names != 0)
            .then(|| self.addresses.file_offset(library.names))
            .flatten()
            .filter(|offset| *offset != 0)
            .or_else(|| self.addresses.file_offset(library.addresses))
    }
}

struct ImportText {
    digesting: DigestsInProgress,
    need: DigestNeed,
    not_yet_digested: Vec<u8>,
    length: u64,
    work: WorkMeter,
}

impl ImportText {
    fn new(need: DigestNeed, work: &WorkMeter) -> Self {
        Self {
            digesting: DigestsInProgress::new(need, work.clone()),
            need,
            not_yet_digested: Vec::with_capacity(TEXT_DIGESTED_AT_ONCE),
            length: 0,
            work: work.clone(),
        }
    }

    fn push(&mut self, library: &[u8], function: &[u8]) -> Result<(), InputError> {
        let before = self.not_yet_digested.len();
        if self.length != 0 {
            self.not_yet_digested.push(b',');
        }
        self.not_yet_digested.extend_from_slice(library);
        self.not_yet_digested.push(b'.');
        self.not_yet_digested
            .extend(function.iter().map(u8::to_ascii_lowercase));
        let added = self.not_yet_digested.len().saturating_sub(before);
        self.length = self
            .length
            .saturating_add(u64::try_from(added).unwrap_or(u64::MAX));
        if self.not_yet_digested.len() >= TEXT_DIGESTED_AT_ONCE {
            self.digest_what_waits()?;
        }
        Ok(())
    }

    fn digest_what_waits(&mut self) -> Result<(), InputError> {
        self.work
            .charge_setup_within_the_budget(SetupWork::ExecutableImports(ImportWork::Text {
                bytes: self.not_yet_digested.len(),
                digests: self.need,
            }))?;
        self.digesting.update(&self.not_yet_digested)?;
        self.not_yet_digested.clear();
        Ok(())
    }

    fn finished(mut self) -> Result<ImportsDigested, InputError> {
        self.digest_what_waits()?;
        Ok(ImportsDigested {
            text_length: self.length,
            digests: self.digesting.finish(),
        })
    }
}

struct Window<'o> {
    object: &'o dyn ObjectBytes,
    work: &'o WorkMeter,
    starts_at: u64,
    filled: usize,
    room: Vec<u8>,
}

impl<'o> Window<'o> {
    const fn of(object: &'o dyn ObjectBytes, work: &'o WorkMeter) -> Self {
        Self {
            object,
            work,
            starts_at: 0,
            filled: 0,
            room: Vec::new(),
        }
    }

    fn bytes(&mut self, at: u64, length: u64) -> Result<Option<&[u8]>, InputError> {
        let there = self.object.length().saturating_sub(at);
        if length > there {
            return Ok(None);
        }
        if self.range_of(at, length).is_none() {
            self.fill_from(at, there.min(WINDOW_BYTES.max(length)))?;
        }
        Ok(self
            .range_of(at, length)
            .and_then(|range| self.room.get(range)))
    }

    fn fill_from(&mut self, at: u64, bytes: u64) -> Result<(), InputError> {
        self.work
            .charge_setup_within_the_budget(SetupWork::ExecutableImports(
                ImportWork::WindowFilled,
            ))?;
        let filled = usize::try_from(bytes).unwrap_or(0);
        if self.room.len() < filled {
            self.room.resize(filled, 0);
        }
        if let Some(room) = self.room.get_mut(..filled) {
            self.object.read_at(at, room)?;
            self.starts_at = at;
            self.filled = filled;
        }
        Ok(())
    }

    fn range_of(&self, at: u64, length: u64) -> Option<std::ops::Range<usize>> {
        let start = usize::try_from(at.checked_sub(self.starts_at)?).ok()?;
        let end = start.checked_add(usize::try_from(length).ok()?)?;
        (end <= self.filled).then_some(start..end)
    }
}

fn up_to_a_zero(bytes: &[u8]) -> &[u8] {
    bytes
        .iter()
        .position(|byte| *byte == 0)
        .and_then(|end| bytes.get(..end))
        .unwrap_or(bytes)
}

const fn may_stand_in_a_function_name(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.')
}

fn begins_with_in_any_case(bytes: &[u8], start: &[u8]) -> bool {
    bytes
        .get(..start.len())
        .is_some_and(|first| first.eq_ignore_ascii_case(start))
}

fn shown_library_name(name: &[u8]) -> &[u8] {
    name.iter()
        .position(|byte| *byte == b'.')
        .and_then(|dot| name.split_at_checked(dot))
        .filter(|(_, extension)| {
            LIBRARY_EXTENSIONS
                .iter()
                .any(|known| begins_with_in_any_case(extension, known))
        })
        .map_or(name, |(stem, _)| stem)
}

fn names_of_ordinals(library: &[u8]) -> &'static [(u16, &'static str)] {
    if WINSOCK_LIBRARIES
        .iter()
        .any(|winsock| begins_with_in_any_case(library, winsock))
    {
        &WINSOCK
    } else if begins_with_in_any_case(library, OLE_AUTOMATION_LIBRARY) {
        &OLE_AUTOMATION
    } else {
        &[]
    }
}

fn name_of_ordinal(names: &[(u16, &'static str)], ordinal: u16) -> Option<&'static str> {
    names
        .binary_search_by_key(&ordinal, |(numbered, _)| *numbered)
        .ok()
        .and_then(|found| names.get(found))
        .map(|(_, name)| *name)
}
