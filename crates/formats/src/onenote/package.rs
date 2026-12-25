use debar_platform::input::ObjectBytes;

use crate::module::ObjectWindow;
use crate::object::Object;
use crate::onenote::bytes::{Cursor, Id, Read, Unread, holds};

const IDENTITIES_AT: u64 = 16;
const BEFORE_THE_PACKAGE: u64 = 64;
const UNITS_FOR_AN_ELEMENT: u64 = 8;

pub mod starts {
    pub const STORAGE_MANIFEST_ROOT: u32 = 0x07;
    pub const REVISION_ROOT: u32 = 0x0a;
    pub const CELL_MANIFEST: u32 = 0x0b;
    pub const STORAGE_MANIFEST: u32 = 0x0c;
    pub const REVISION_MAPPING: u32 = 0x0d;
    pub const CELL_MAPPING: u32 = 0x0e;
    pub const MANIFEST_MAPPING: u32 = 0x11;
    pub const GROUP_REFERENCE: u32 = 0x19;
    pub const REVISION_MANIFEST: u32 = 0x1a;
    pub const DATA_ELEMENT: u32 = 0x01;
    pub const BLOB: u32 = 0x02;
    pub const OBJECT_EXCLUDED: u32 = 0x03;
    pub const BLOB_DECLARED: u32 = 0x05;
    pub const PACKAGE_OF_ELEMENTS: u32 = 0x15;
    pub const OBJECT_DATA: u32 = 0x16;
    pub const OBJECT_DECLARED: u32 = 0x18;
    pub const BLOB_REFERENCE: u32 = 0x1c;
    pub const DECLARATIONS: u32 = 0x1d;
    pub const GROUP_DATA: u32 = 0x1e;
    pub const FRAGMENT: u32 = 0x6a;
    pub const METADATA: u32 = 0x78;
    pub const METADATA_BLOCK: u32 = 0x79;
    pub const PACKAGE: u32 = 0x7a;
}
use starts::{
    BLOB, BLOB_DECLARED, BLOB_REFERENCE, CELL_MANIFEST, CELL_MAPPING, DATA_ELEMENT, DECLARATIONS,
    FRAGMENT, GROUP_DATA, GROUP_REFERENCE, MANIFEST_MAPPING, METADATA, METADATA_BLOCK, OBJECT_DATA,
    OBJECT_DECLARED, OBJECT_EXCLUDED, PACKAGE, PACKAGE_OF_ELEMENTS, REVISION_MANIFEST,
    REVISION_MAPPING, REVISION_ROOT, STORAGE_MANIFEST, STORAGE_MANIFEST_ROOT,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Grammar {
    OfTheReference,
    OfTheFormat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ElementKind {
    StorageIndex,
    StorageManifest,
    CellManifest,
    RevisionManifest,
    ObjectGroup,
    Fragment,
    Blob,
}

impl ElementKind {
    const fn of(number: u64) -> Option<Self> {
        Some(match number {
            1 => Self::StorageIndex,
            2 => Self::StorageManifest,
            3 => Self::CellManifest,
            4 => Self::RevisionManifest,
            5 => Self::ObjectGroup,
            6 => Self::Fragment,
            10 => Self::Blob,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Element {
    pub kind: ElementKind,
    pub id: Id,
    pub body_at: u64,
}

const ROOT_ROLE: [u8; 16] = [
    0xf8, 0x17, 0x37, 0x4a, 0x14, 0x1c, 0xe7, 0x49, 0x95, 0x26, 0x81, 0xd9, 0x42, 0xde, 0x17, 0x41,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Content,
    Metadata,
    KeyOfAPassword,
    VersionMetadata,
}

impl Role {
    fn of(id: Id) -> Option<Self> {
        if id.guid != ROOT_ROLE {
            return None;
        }
        Some(match id.value {
            1 => Self::Content,
            2 => Self::Metadata,
            3 => Self::KeyOfAPassword,
            4 => Self::VersionMetadata,
            _ => return None,
        })
    }
}

pub enum Seen {
    Element(Element),
    KeyOfAPassword,
    PieceOfAnElement(ObjectWindow),
    NamedBlob(Id),
    HeldWhole(ObjectWindow),
    KindOfAnObject(ObjectWindow),
    PropertiesOfAnObject(ObjectWindow),
    PartsNotAsDeclared,
}

pub struct ReadUpTo {
    pub at: u64,
    pub ended: Read<()>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Width {
    Sixteen,
    ThirtyTwo,
    Either,
}

impl Cursor<'_, '_> {
    pub fn any_start(&mut self) -> Read<u32> {
        self.start_of(Width::Either)
    }

    pub fn short_start(&mut self) -> Read<u32> {
        self.start_of(Width::Sixteen)
    }

    fn start_of(&mut self, width: Width) -> Read<u32> {
        let short = match (width, self.next_byte()? & 0b11) {
            (Width::Sixteen | Width::Either, 0b00) => true,
            (Width::ThirtyTwo | Width::Either, 0b10) => false,
            _ => return Err(Unread::NotAsTheFormatHasIt),
        };
        if short {
            return Ok(u32::from(self.u16()?) >> 3 & 0x3f);
        }
        let start = self.u32()?;
        if start >> 17 == 0x7fff {
            self.compact()?;
        }
        Ok(start >> 3 & 0x3fff)
    }

    fn expect(&mut self, width: Width, kind: u32) -> Read<()> {
        let found = self.start_of(width)?;
        holds(found == kind)
    }

    pub fn expect_a_start(&mut self, kind: u32) -> Read<()> {
        self.expect(Width::Either, kind)
    }

    pub fn expect_a_short_start(&mut self, kind: u32) -> Read<()> {
        self.expect(Width::Sixteen, kind)
    }

    pub fn is_at_the_end_of(&mut self, kind: u32) -> Read<bool> {
        Ok(u32::from(self.next_byte()?) == end_of(kind))
    }

    pub fn ended(&mut self, kind: u32) -> Read<bool> {
        let ended = self.is_at_the_end_of(kind)?;
        if ended {
            self.skip(1)?;
        }
        Ok(ended)
    }

    fn metadata_ended(&mut self, grammar: Grammar) -> Read<bool> {
        if grammar == Grammar::OfTheReference || self.next_byte()? & 0b11 != 0b11 {
            return Ok(false);
        }
        let end = self.u16()?;
        holds(u32::from(end) == long_end_of(METADATA_BLOCK))?;
        Ok(true)
    }

    fn expect_the_end_of(&mut self, kind: u32) -> Read<()> {
        let ended = self.ended(kind)?;
        holds(ended)
    }

    pub fn item(&mut self) -> Read<ObjectWindow> {
        let length = self.compact()?;
        let offset = self.at();
        self.skip(length)?;
        Ok(ObjectWindow { offset, length })
    }
}

const fn end_of(kind: u32) -> u32 {
    kind << 2 | 0b01
}

const fn long_end_of(kind: u32) -> u32 {
    kind << 2 | 0b11
}

pub fn read_package(
    object: &Object<'_>,
    grammar: Grammar,
    seen: &mut dyn FnMut(Seen) -> Read<()>,
) -> ReadUpTo {
    let mut cursor = Cursor::between(object, BEFORE_THE_PACKAGE, object.length());
    let mut read_up_to = BEFORE_THE_PACKAGE;
    let ended = read_elements(object, grammar, &mut cursor, &mut read_up_to, seen);
    ReadUpTo {
        at: read_up_to.min(object.length()),
        ended,
    }
}

fn read_elements(
    object: &Object<'_>,
    grammar: Grammar,
    cursor: &mut Cursor<'_, '_>,
    read_up_to: &mut u64,
    seen: &mut dyn FnMut(Seen) -> Read<()>,
) -> Read<()> {
    if grammar == Grammar::OfTheReference {
        let mut identities = Cursor::between(object, IDENTITIES_AT, BEFORE_THE_PACKAGE);
        let of_the_file: [u8; 16] = identities.take()?;
        holds(of_the_file == identities.take()?)?;
    }
    let padding = cursor.u32()?;
    holds(padding == 0)?;
    cursor.expect(Width::ThirtyTwo, PACKAGE)?;
    cursor.id()?;
    cursor.take::<16>()?;
    cursor.expect_a_short_start(PACKAGE_OF_ELEMENTS)?;
    let padding = cursor.u8()?;
    holds(padding == 0)?;
    *read_up_to = cursor.at();
    while !cursor.ended(PACKAGE_OF_ELEMENTS)? {
        read_an_element(object, grammar, cursor, seen)?;
        *read_up_to = cursor.at();
    }
    let end = cursor.u16()?;
    holds(u32::from(end) == long_end_of(PACKAGE))?;
    *read_up_to = cursor.at();
    Ok(())
}

fn read_an_element(
    object: &Object<'_>,
    grammar: Grammar,
    cursor: &mut Cursor<'_, '_>,
    seen: &mut dyn FnMut(Seen) -> Read<()>,
) -> Read<()> {
    object
        .work()
        .charge_within_the_budget(UNITS_FOR_AN_ELEMENT)?;
    cursor.expect_a_short_start(DATA_ELEMENT)?;
    let id = cursor.id()?;
    cursor.past_a_serial_number()?;
    let kind = ElementKind::of(cursor.compact()?).ok_or(Unread::NotAsTheFormatHasIt)?;
    seen(Seen::Element(Element {
        kind,
        id,
        body_at: cursor.at(),
    }))?;
    match kind {
        ElementKind::StorageIndex => each_mapping(cursor, &mut |_| Ok(())),
        ElementKind::StorageManifest => each_root_cell(cursor, &mut |_, _| Ok(())).map(|_| ()),
        ElementKind::CellManifest => {
            current_revision(cursor)?;
            cursor.expect_the_end_of(DATA_ELEMENT)
        }
        ElementKind::RevisionManifest => each_part_of_a_revision(cursor, &mut |part| match part {
            OfARevision::Root {
                role: Some(Role::KeyOfAPassword),
                ..
            } => seen(Seen::KeyOfAPassword),
            OfARevision::Root { .. } | OfARevision::Group(_) => Ok(()),
        })
        .map(|_| ()),
        ElementKind::ObjectGroup => read_a_group(object, grammar, cursor, seen),
        ElementKind::Fragment => {
            cursor.expect_a_start(FRAGMENT)?;
            cursor.id()?;
            let of_the_element = cursor.compact()?;
            cursor.compact()?;
            let of_the_piece = cursor.compact()?;
            let length = match grammar {
                Grammar::OfTheReference => of_the_element,
                Grammar::OfTheFormat => of_the_piece,
            };
            let offset = cursor.at();
            cursor.skip(length)?;
            seen(Seen::PieceOfAnElement(ObjectWindow { offset, length }))?;
            if grammar == Grammar::OfTheFormat {
                cursor.ended(DATA_ELEMENT)?;
            }
            Ok(())
        }
        ElementKind::Blob => {
            let blob = blob_at(cursor)?;
            seen(Seen::HeldWhole(blob))?;
            cursor.expect_the_end_of(DATA_ELEMENT)
        }
    }
}

pub fn blob_at(cursor: &mut Cursor<'_, '_>) -> Read<ObjectWindow> {
    cursor.expect_a_start(BLOB)?;
    cursor.item()
}

pub fn current_revision(cursor: &mut Cursor<'_, '_>) -> Read<Id> {
    cursor.expect_a_short_start(CELL_MANIFEST)?;
    cursor.id()
}

pub enum Mapping {
    OfACell { cell: (Id, Id), to: Id },
    OfARevision { revision: Id, to: Id },
}

pub fn each_mapping(
    cursor: &mut Cursor<'_, '_>,
    each: &mut dyn FnMut(Mapping) -> Read<()>,
) -> Read<()> {
    while !cursor.ended(DATA_ELEMENT)? {
        match cursor.short_start()? {
            MANIFEST_MAPPING => {
                cursor.id()?;
            }
            CELL_MAPPING => {
                let cell = cursor.cell()?;
                let to = cursor.id()?;
                each(Mapping::OfACell { cell, to })?;
            }
            REVISION_MAPPING => {
                let revision = cursor.id()?;
                let to = cursor.id()?;
                each(Mapping::OfARevision { revision, to })?;
            }
            _ => return Err(Unread::NotAsTheFormatHasIt),
        }
        cursor.past_a_serial_number()?;
    }
    Ok(())
}

pub fn each_root_cell(
    cursor: &mut Cursor<'_, '_>,
    each: &mut dyn FnMut(Id, (Id, Id)) -> Read<()>,
) -> Read<[u8; 16]> {
    cursor.expect_a_short_start(STORAGE_MANIFEST)?;
    let schema = cursor.take()?;
    while !cursor.ended(DATA_ELEMENT)? {
        cursor.expect_a_short_start(STORAGE_MANIFEST_ROOT)?;
        let root = cursor.id()?;
        let cell = cursor.cell()?;
        each(root, cell)?;
    }
    Ok(schema)
}

pub enum OfARevision {
    Root { role: Option<Role>, object: Id },
    Group(Id),
}

pub fn each_part_of_a_revision(
    cursor: &mut Cursor<'_, '_>,
    each: &mut dyn FnMut(OfARevision) -> Read<()>,
) -> Read<Id> {
    cursor.expect_a_short_start(REVISION_MANIFEST)?;
    cursor.id()?;
    let base = cursor.id()?;
    while !cursor.ended(DATA_ELEMENT)? {
        match cursor.short_start()? {
            REVISION_ROOT => {
                let role = Role::of(cursor.id()?);
                let object = cursor.id()?;
                each(OfARevision::Root { role, object })?;
            }
            GROUP_REFERENCE => {
                let group = cursor.id()?;
                each(OfARevision::Group(group))?;
            }
            _ => return Err(Unread::NotAsTheFormatHasIt),
        }
    }
    Ok(base)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Declared {
    pub id: Id,
    pub partition: u64,
    pub blob: Option<Id>,
}

pub fn next_declared(cursor: &mut Cursor<'_, '_>) -> Read<Option<Declared>> {
    if cursor.ended(DECLARATIONS)? {
        return Ok(None);
    }
    let kind = cursor.any_start()?;
    let id = cursor.id()?;
    let blob = match kind {
        OBJECT_DECLARED => None,
        BLOB_DECLARED => Some(cursor.id()?),
        _ => return Err(Unread::NotAsTheFormatHasIt),
    };
    let partition = cursor.compact()?;
    if kind == OBJECT_DECLARED {
        cursor.compact()?;
    }
    cursor.compact()?;
    cursor.compact()?;
    Ok(Some(Declared {
        id,
        partition,
        blob,
    }))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Held {
    Here(ObjectWindow),
    InTheBlob(Id),
    Excluded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataOfAnObject {
    pub references_at: u64,
    pub held: Held,
}

pub fn next_data(cursor: &mut Cursor<'_, '_>) -> Read<Option<DataOfAnObject>> {
    if cursor.ended(GROUP_DATA)? {
        return Ok(None);
    }
    let kind = cursor.any_start()?;
    holds(matches!(
        kind,
        OBJECT_EXCLUDED | OBJECT_DATA | BLOB_REFERENCE
    ))?;
    let references_at = cursor.at();
    cursor.past_ids()?;
    cursor.past_cells()?;
    let held = match kind {
        OBJECT_DATA => Held::Here(cursor.item()?),
        BLOB_REFERENCE => Held::InTheBlob(cursor.id()?),
        _ => {
            cursor.compact()?;
            Held::Excluded
        }
    };
    Ok(Some(DataOfAnObject {
        references_at,
        held,
    }))
}

pub fn past_the_declarations(
    cursor: &mut Cursor<'_, '_>,
    grammar: Grammar,
    named_blob: &mut dyn FnMut(Id) -> Read<()>,
) -> Read<()> {
    while let Some(declared) = next_declared(cursor)? {
        if let Some(blob) = declared.blob {
            named_blob(blob)?;
        }
    }
    let mut kind = cursor.any_start()?;
    if kind == METADATA_BLOCK {
        while !cursor.metadata_ended(grammar)? {
            cursor.expect(Width::ThirtyTwo, METADATA)?;
            if cursor.compact()? > 4 && grammar == Grammar::OfTheReference {
                return Err(Unread::LeavesTheReferenceWithoutAnAnswer);
            }
        }
        kind = cursor.any_start()?;
    }
    holds(kind == GROUP_DATA)
}

fn read_a_group(
    object: &Object<'_>,
    grammar: Grammar,
    cursor: &mut Cursor<'_, '_>,
    seen: &mut dyn FnMut(Seen) -> Read<()>,
) -> Read<()> {
    cursor.expect_a_start(DECLARATIONS)?;
    let mut declared_beside = Cursor::between(object, cursor.at(), cursor.end());
    past_the_declarations(cursor, grammar, &mut |blob| seen(Seen::NamedBlob(blob)))?;
    let mut as_declared = true;
    while let Some(data) = next_data(cursor)? {
        let declared = if as_declared {
            next_declared(&mut declared_beside)?
        } else {
            None
        };
        as_declared = declared.is_some();
        match data.held {
            Held::Here(window) => {
                seen(match declared.map(|declared| declared.partition) {
                    Some(partitions::KIND) => Seen::KindOfAnObject(window),
                    Some(partitions::PROPERTIES) => Seen::PropertiesOfAnObject(window),
                    Some(_) | None => Seen::HeldWhole(window),
                })?;
            }
            Held::InTheBlob(blob) => seen(Seen::NamedBlob(blob))?,
            Held::Excluded => {}
        }
    }
    if !as_declared || next_declared(&mut declared_beside)?.is_some() {
        seen(Seen::PartsNotAsDeclared)?;
    }
    cursor.expect_the_end_of(DATA_ELEMENT)
}

pub mod partitions {
    pub const PROPERTIES: u64 = 1;
    pub const FILE_DATA: u64 = 2;
    pub const KIND: u64 = 4;
}
