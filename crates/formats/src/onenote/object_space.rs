use debar_matching::WorkMeter;
use debar_platform::input::ObjectBytes;

use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::onenote::bytes::{CellId, Cursor, Id, Read, Unread, holds, room_was_found};
use crate::onenote::package::{
    Declared, Element, ElementKind, Grammar, Held, Mapping, OfARevision, Role, Seen, blob_at,
    current_revision, each_mapping, each_part_of_a_revision, each_root_cell, next_data,
    next_declared, partitions, past_the_declarations, read_package, starts,
};
use crate::onenote::property_sets::{Form, Found, PropertySets, identities_of};

const HEADER_CELL_ROOT: Id = Id {
    guid: [
        0x9c, 0x31, 0x5a, 0x1a, 0x6b, 0xc2, 0xaa, 0x41, 0xb9, 0xc5, 0x9b, 0xd8, 0xc4, 0x4e, 0x07,
        0xd4,
    ],
    value: 1,
};
const DATA_ROOT: Id = Id {
    guid: [
        0xb9, 0xfa, 0xde, 0x84, 0xa3, 0xaa, 0x0d, 0x4a, 0xa3, 0xa8, 0x52, 0x0c, 0x77, 0xac, 0x70,
        0x73,
    ],
    value: 2,
};
const SECTION_SCHEMA: [u8; 16] = [
    0xb4, 0x7c, 0x93, 0x1f, 0x6f, 0xb2, 0x5f, 0x44, 0xb9, 0xf8, 0x17, 0xe2, 0x01, 0x60, 0xe4, 0x61,
];
const FILE_IDENTITY: u32 = 0x1d94;
const FILE_ANCESTOR_IDENTITY: u32 = 0x1d95;
const FILE_LAST_CODE_VERSION: u32 = 0x1d99;
const FILE_NAME_CHECKSUM: u32 = 0x1d93;
const UNITS_FOR_A_COMPARISON: u64 = 1;
const UNITS_FOR_AN_ITEM: u64 = 4;
const TIMES_ITS_LENGTH_IS_READ_FOR_ITS_SPACES: u64 = 4;
const READ_FOR_ITS_SPACES_WHATEVER_ITS_LENGTH: u64 = 1024 * 1024;

pub fn charge_an_ordering(work: &WorkMeter, items: usize) -> Read<()> {
    let steps = u64::from(items.checked_ilog2().unwrap_or(0)).saturating_add(1);
    work.charge_within_the_budget(
        u64::try_from(items)
            .unwrap_or(u64::MAX)
            .saturating_mul(UNITS_FOR_AN_ITEM.saturating_add(steps)),
    )?;
    Ok(())
}

pub fn charge_a_look_up(work: &WorkMeter, items: usize) -> Read<()> {
    let steps = u64::from(items.checked_ilog2().unwrap_or(0)).saturating_add(1);
    work.charge_within_the_budget(steps.saturating_mul(UNITS_FOR_A_COMPARISON))?;
    Ok(())
}

struct Placed {
    element: Element,
    read_for: Option<u32>,
    alone: Alone,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Alone {
    NotChecked,
    Sound,
    SoundOnlyBesideAnother,
}

#[derive(Debug, Clone, Copy)]
pub struct CellOfTheStore {
    pub cell: CellId,
    to: Id,
    pub walked: bool,
    pub named_last: Option<usize>,
}

struct RevisionMapped {
    revision: Id,
    to: Id,
}

pub struct Store<'a, 'o> {
    pub object: &'a Object<'o>,
    memory: BoundedMemory,
    elements: ChargedList<Placed>,
    pub cells: ChargedList<CellOfTheStore>,
    revisions: ChargedList<RevisionMapped>,
    spaces_read: u32,
    read_for_its_spaces: u64,
}

pub struct Roots {
    header: CellId,
    data: CellId,
    schema: [u8; 16],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmbeddedInARun {
    Nothing,
    EndOfALine,
    Space,
    Ink,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Checked {
    NotYet,
    Begun,
    Whole,
}

#[derive(Debug, Clone, Copy)]
pub struct ObjectOfASpace {
    pub id: Id,
    pub kind: u32,
    pub references_at: u64,
    pub properties: ObjectWindow,
    pub file_data: Option<ObjectWindow>,
    pub checked: Checked,
    pub gathered: bool,
    pub in_a_run: EmbeddedInARun,
}

pub struct Space {
    pub id: Id,
    pub content: Option<Id>,
    pub metadata: Option<Id>,
    pub objects: ChargedList<ObjectOfASpace>,
}

impl Roots {
    pub fn holds_the_section_itself(&self, cell: CellId) -> bool {
        cell == self.header || cell == self.data
    }
}

impl Space {
    pub fn position_of(&self, work: &WorkMeter, id: Id) -> Read<usize> {
        charge_a_look_up(work, self.objects.len())?;
        self.objects
            .as_slice()
            .binary_search_by(|placed| placed.id.cmp(&id))
            .map_err(|_| Unread::NotAsTheFormatHasIt)
    }
}

struct InAGroup {
    id: Id,
    group: u32,
    partition: u64,
    group_is_whole: bool,
    references_at: u64,
    held: Option<Held>,
}

impl<'a, 'o> Store<'a, 'o> {
    pub fn of(object: &'a Object<'o>, memory: &BoundedMemory) -> Read<Self> {
        let mut elements = ChargedList::within(memory);
        read_package(object, Grammar::OfTheReference, &mut |seen| match seen {
            Seen::Element(element) => room_was_found(elements.pushed(Placed {
                element,
                read_for: None,
                alone: Alone::NotChecked,
            })),
            Seen::KeyOfAPassword
            | Seen::PieceOfAnElement(_)
            | Seen::NamedBlob(_)
            | Seen::HeldWhole(_)
            | Seen::KindOfAnObject(_)
            | Seen::PropertiesOfAnObject(_)
            | Seen::PartsNotAsDeclared => Ok(()),
        })
        .ended?;
        charge_an_ordering(&object.work(), elements.len())?;
        elements.sort_by_key(|placed| (placed.element.kind, placed.element.id));
        elements.join_neighbours(|before, next| {
            let again =
                (before.element.kind, before.element.id) == (next.element.kind, next.element.id);
            if again {
                before.element = next.element;
            }
            again
        });
        Ok(Self {
            object,
            memory: memory.clone(),
            elements,
            cells: ChargedList::within(memory),
            revisions: ChargedList::within(memory),
            spaces_read: 0,
            read_for_its_spaces: 0,
        })
    }

    pub fn memory(&self) -> &BoundedMemory {
        &self.memory
    }

    fn first_of(&self, kind: ElementKind) -> Read<Cursor<'a, 'o>> {
        self.elements
            .as_slice()
            .iter()
            .map(|placed| placed.element)
            .find(|element| element.kind == kind)
            .map(|element| self.cursor_at(element.body_at))
            .ok_or(Unread::NotAsTheFormatHasIt)
    }

    fn cursor_at(&self, at: u64) -> Cursor<'a, 'o> {
        Cursor::between(self.object, at, u64::MAX)
    }

    fn position_of(&self, kind: ElementKind, id: Id) -> Read<usize> {
        charge_a_look_up(&self.object.work(), self.elements.len())?;
        self.elements
            .as_slice()
            .binary_search_by(|placed| (placed.element.kind, placed.element.id).cmp(&(kind, id)))
            .map_err(|_| Unread::NotAsTheFormatHasIt)
    }

    fn element(&self, kind: ElementKind, id: Id) -> Read<Cursor<'a, 'o>> {
        let at = self.position_of(kind, id)?;
        self.elements
            .as_slice()
            .get(at)
            .map(|placed| self.cursor_at(placed.element.body_at))
            .ok_or(Unread::NotAsTheFormatHasIt)
    }

    fn element_once_for_a_space(
        &mut self,
        kind: ElementKind,
        id: Id,
    ) -> Read<Option<Cursor<'a, 'o>>> {
        let at = self.position_of(kind, id)?;
        let space = self.spaces_read;
        let Some(placed) = self.elements.get_mut(at) else {
            return Err(Unread::NotAsTheFormatHasIt);
        };
        if placed.read_for == Some(space) {
            return Ok(None);
        }
        placed.read_for = Some(space);
        let body_at = placed.element.body_at;
        Ok(Some(self.cursor_at(body_at)))
    }

    pub fn read_its_index(&mut self) -> Read<Roots> {
        let mut index = self.first_of(ElementKind::StorageIndex)?;
        let cells = &mut self.cells;
        let revisions = &mut self.revisions;
        each_mapping(&mut index, &mut |mapping| {
            room_was_found(match mapping {
                Mapping::OfACell { cell, to } => cells.pushed(CellOfTheStore {
                    cell,
                    to,
                    walked: false,
                    named_last: None,
                }),
                Mapping::OfARevision { revision, to } => {
                    revisions.pushed(RevisionMapped { revision, to })
                }
            })
        })?;
        let work = self.object.work();
        charge_an_ordering(&work, self.cells.len())?;
        self.cells.sort_by_key(|mapped| mapped.cell);
        self.cells.join_neighbours(|before, next| {
            let again = before.cell == next.cell;
            if again {
                *before = *next;
            }
            again
        });
        charge_an_ordering(&work, self.revisions.len())?;
        self.revisions.sort_by_key(|mapped| mapped.revision);
        self.revisions.join_neighbours(|before, next| {
            let again = before.revision == next.revision;
            if again {
                before.to = next.to;
            }
            again
        });
        let mut header = None;
        let mut data = None;
        let mut manifest = self.first_of(ElementKind::StorageManifest)?;
        let schema = each_root_cell(&mut manifest, &mut |root, cell| {
            if root == HEADER_CELL_ROOT {
                header = Some(cell);
            } else if root == DATA_ROOT {
                data = Some(cell);
            }
            Ok(())
        })?;
        Ok(Roots {
            header: header.ok_or(Unread::NotAsTheFormatHasIt)?,
            data: data.ok_or(Unread::NotAsTheFormatHasIt)?,
            schema,
        })
    }

    pub fn position_of_cell(&self, cell: CellId) -> Read<usize> {
        charge_a_look_up(&self.object.work(), self.cells.len())?;
        self.cells
            .as_slice()
            .binary_search_by(|mapped| mapped.cell.cmp(&cell))
            .map_err(|_| Unread::NotAsTheFormatHasIt)
    }

    fn revision_mapped(&self, revision: Id) -> Read<Id> {
        charge_a_look_up(&self.object.work(), self.revisions.len())?;
        self.revisions
            .as_slice()
            .binary_search_by(|mapped| mapped.revision.cmp(&revision))
            .ok()
            .and_then(|at| self.revisions.as_slice().get(at))
            .map(|mapped| mapped.to)
            .ok_or(Unread::NotAsTheFormatHasIt)
    }

    fn revision_of_the_cell_at(&self, at: usize) -> Read<Id> {
        let to = self
            .cells
            .as_slice()
            .get(at)
            .ok_or(Unread::NotAsTheFormatHasIt)?
            .to;
        let current = current_revision(&mut self.element(ElementKind::CellManifest, to)?)?;
        self.revision_mapped(current)
    }

    pub fn check_each_space(&mut self, roots: &Roots, sets: &mut PropertySets) -> Read<Space> {
        self.check_the_header(roots.header, sets)?;
        let data = self.space_of(self.position_of_cell(roots.data)?, sets)?;
        for at in 0..self.cells.len() {
            let Some(mapped) = self.cells.as_slice().get(at).copied() else {
                break;
            };
            if mapped.to.is_nil() {
                self.object
                    .work()
                    .charge_within_the_budget(UNITS_FOR_AN_ITEM)?;
            } else if mapped.cell != roots.header
                && mapped.cell != roots.data
                && !self.every_group_is_sound_alone(at, sets)?
            {
                self.space_of(at, sets)?;
            }
        }
        holds(roots.schema == SECTION_SCHEMA)?;
        Ok(data)
    }

    fn check_the_header(&mut self, cell: CellId, sets: &mut PropertySets) -> Read<()> {
        let revision = self.revision_of_the_cell_at(self.position_of_cell(cell)?)?;
        let mut first_group = None;
        let mut groups = ChargedList::within(&self.memory);
        let mut manifest = self.element(ElementKind::RevisionManifest, revision)?;
        each_part_of_a_revision(&mut manifest, &mut |part| {
            if let OfARevision::Group(group) = part {
                first_group.get_or_insert(group);
                room_was_found(groups.pushed(group))?;
            }
            Ok(())
        })?;
        for group in groups.as_slice() {
            self.position_of(ElementKind::ObjectGroup, *group)?;
        }
        let group = first_group.ok_or(Unread::NotAsTheFormatHasIt)?;
        let mut data = self.element(ElementKind::ObjectGroup, group)?;
        let mut declared = self.declarations_of(&mut data)?;
        while let (Some(declaration), Some(data)) =
            (next_declared(&mut declared)?, next_data(&mut data)?)
        {
            if declaration.partition != partitions::PROPERTIES {
                continue;
            }
            let Held::Here(window) = data.held else {
                break;
            };
            let identities = identities_of(self.object, window.offset, window.end())?;
            sets.read(self.object, identities.set_at, window.end())?;
            let a_guid = |found: Found| found.form == Form::Bytes && found.value >= 16;
            let a_number = |found: Found| found.form == Form::U32;
            holds(sets.find(FILE_IDENTITY).is_some_and(a_guid))?;
            holds(sets.find(FILE_ANCESTOR_IDENTITY).is_some_and(a_guid))?;
            holds(sets.find(FILE_LAST_CODE_VERSION).is_none_or(a_number))?;
            return holds(sets.find(FILE_NAME_CHECKSUM).is_some_and(a_number));
        }
        Err(Unread::NotAsTheFormatHasIt)
    }

    fn declarations_of(&self, group: &mut Cursor<'a, 'o>) -> Read<Cursor<'a, 'o>> {
        group.expect_a_start(starts::DECLARATIONS)?;
        let declared = self.cursor_at(group.at());
        past_the_declarations(group, Grammar::OfTheReference, &mut |_| Ok(()))?;
        Ok(declared)
    }

    fn every_group_is_sound_alone(
        &mut self,
        cell_at: usize,
        sets: &mut PropertySets,
    ) -> Read<bool> {
        self.spaces_read = self.spaces_read.saturating_add(1);
        let mut revisions = ChargedList::within(&self.memory);
        let mut groups = ChargedList::within(&self.memory);
        let mut all_sound = true;
        let mut next = Some(self.revision_of_the_cell_at(cell_at)?);
        while let Some(revision) = next {
            let at = self.position_of(ElementKind::RevisionManifest, revision)?;
            if self.alone(at) == Alone::Sound {
                break;
            }
            if self.is_read_for_this_space(at) {
                return Ok(false);
            }
            room_was_found(revisions.pushed(at))?;
            next = self.next_revision(revision, &mut groups, &mut |_, _| {})?;
            for group in groups.as_slice() {
                all_sound &= self.group_is_sound_alone(*group, sets)?;
            }
        }
        if all_sound {
            for at in revisions.as_slice() {
                self.found_alone(*at, Alone::Sound);
            }
        }
        Ok(all_sound)
    }

    fn is_read_for_this_space(&self, at: usize) -> bool {
        self.elements
            .as_slice()
            .get(at)
            .is_some_and(|placed| placed.read_for == Some(self.spaces_read))
    }

    fn alone(&self, at: usize) -> Alone {
        self.elements
            .as_slice()
            .get(at)
            .map_or(Alone::NotChecked, |placed| placed.alone)
    }

    fn found_alone(&mut self, at: usize, found: Alone) {
        if let Some(placed) = self.elements.get_mut(at) {
            placed.alone = found;
        }
    }

    fn group_is_sound_alone(&mut self, group: Id, sets: &mut PropertySets) -> Read<bool> {
        let at = self.position_of(ElementKind::ObjectGroup, group)?;
        if self.alone(at) == Alone::NotChecked {
            let mut in_the_group = ChargedList::within(&self.memory);
            let data = self.element(ElementKind::ObjectGroup, group)?;
            self.read_a_group(data, 0, &mut in_the_group)?;
            let found = match self.each_object_of(&mut in_the_group, sets, &mut |_| Ok(())) {
                Ok(()) => Alone::Sound,
                Err(Unread::NotAsTheFormatHasIt | Unread::LeavesTheReferenceWithoutAnAnswer) => {
                    Alone::SoundOnlyBesideAnother
                }
                Err(unread) => return Err(unread),
            };
            self.found_alone(at, found);
        }
        Ok(self.alone(at) == Alone::Sound)
    }

    fn next_revision(
        &mut self,
        revision: Id,
        groups: &mut ChargedList<Id>,
        root: &mut dyn FnMut(Role, Id),
    ) -> Read<Option<Id>> {
        let mut manifest = self
            .element_once_for_a_space(ElementKind::RevisionManifest, revision)?
            .ok_or(Unread::LeavesTheReferenceWithoutAnAnswer)?;
        let start = manifest.at();
        groups.clear();
        let base = each_part_of_a_revision(&mut manifest, &mut |part| match part {
            OfARevision::Root { role, object } => {
                root(role.ok_or(Unread::NotAsTheFormatHasIt)?, object);
                Ok(())
            }
            OfARevision::Group(group) => room_was_found(groups.pushed(group)),
        })?;
        self.was_read_for_a_space(manifest.at().saturating_sub(start))?;
        if base.is_nil() {
            Ok(None)
        } else {
            self.revision_mapped(base).map(Some)
        }
    }

    fn was_read_for_a_space(&mut self, length: u64) -> Read<()> {
        self.read_for_its_spaces = self.read_for_its_spaces.saturating_add(length);
        let most = self
            .object
            .length()
            .saturating_mul(TIMES_ITS_LENGTH_IS_READ_FOR_ITS_SPACES)
            .saturating_add(READ_FOR_ITS_SPACES_WHATEVER_ITS_LENGTH);
        if self.read_for_its_spaces > most {
            return Err(Unread::TheSameTooOften);
        }
        Ok(())
    }

    pub fn space_of(&mut self, cell_at: usize, sets: &mut PropertySets) -> Read<Space> {
        self.spaces_read = self.spaces_read.saturating_add(1);
        let Some(mapped) = self.cells.as_slice().get(cell_at).copied() else {
            return Err(Unread::NotAsTheFormatHasIt);
        };
        let mut space = Space {
            id: mapped.cell.1,
            content: None,
            metadata: None,
            objects: ChargedList::within(&self.memory),
        };
        let mut in_groups = ChargedList::within(&self.memory);
        let mut groups = ChargedList::within(&self.memory);
        let mut groups_read = 0u32;
        let mut next = Some(self.revision_of_the_cell_at(cell_at)?);
        while let Some(revision) = next {
            let at = self.position_of(ElementKind::RevisionManifest, revision)?;
            if self.is_read_for_this_space(at) {
                self.each_object_of(&mut in_groups, sets, &mut |_| Ok(()))?;
                return Err(Unread::LeavesTheReferenceWithoutAnAnswer);
            }
            next = self.next_revision(revision, &mut groups, &mut |role, object| match role {
                Role::Content => space.content = Some(object),
                Role::Metadata => space.metadata = Some(object),
                Role::KeyOfAPassword | Role::VersionMetadata => {}
            })?;
            for group in groups.as_slice() {
                if let Some(group) =
                    self.element_once_for_a_space(ElementKind::ObjectGroup, *group)?
                {
                    groups_read = groups_read.saturating_add(1);
                    let length = self.read_a_group(group, groups_read, &mut in_groups)?;
                    self.was_read_for_a_space(length)?;
                }
            }
        }
        self.each_object_of(&mut in_groups, sets, &mut |placed| {
            room_was_found(space.objects.pushed(placed))
        })?;
        Ok(space)
    }

    fn read_a_group(
        &self,
        mut data: Cursor<'a, 'o>,
        group: u32,
        in_groups: &mut ChargedList<InAGroup>,
    ) -> Read<u64> {
        let start = data.at();
        let first = in_groups.len();
        let mut declared = self.declarations_of(&mut data)?;
        let mut more_data = true;
        while let Some(Declared { id, partition, .. }) = next_declared(&mut declared)? {
            let found = if more_data {
                next_data(&mut data)?
            } else {
                None
            };
            more_data = found.is_some();
            room_was_found(in_groups.pushed(InAGroup {
                id,
                group,
                partition,
                group_is_whole: true,
                references_at: found.map_or(0, |found| found.references_at),
                held: found.map(|found| found.held),
            }))?;
        }
        if !more_data || next_data(&mut data)?.is_some() {
            for at in first..in_groups.len() {
                if let Some(of_the_group) = in_groups.get_mut(at) {
                    of_the_group.group_is_whole = false;
                }
            }
        }
        Ok(data.at().saturating_sub(start))
    }

    fn each_object_of(
        &self,
        in_groups: &mut ChargedList<InAGroup>,
        sets: &mut PropertySets,
        each: &mut dyn FnMut(ObjectOfASpace) -> Read<()>,
    ) -> Read<()> {
        charge_an_ordering(&self.object.work(), in_groups.len())?;
        in_groups.sort_by_key(|held| (held.id, held.group, held.partition));
        let mut rest = in_groups.as_slice();
        while let Some(first) = rest.first() {
            let others = rest
                .iter()
                .position(|held| held.id != first.id)
                .unwrap_or(rest.len());
            let (declared, after) = rest.split_at(others);
            rest = after;
            let in_its_group = || declared.iter().filter(|held| held.group == first.group);
            holds(first.group_is_whole)?;
            let in_partition = |partition: u64| {
                in_its_group()
                    .rfind(|held| held.partition == partition)
                    .and_then(|held| held.held.map(|found| (found, held.references_at)))
            };
            let placed = self.object_of(
                first.id,
                in_partition(partitions::KIND),
                in_partition(partitions::PROPERTIES),
                in_partition(partitions::FILE_DATA),
                sets,
            )?;
            each(placed)?;
        }
        Ok(())
    }

    fn object_of(
        &self,
        id: Id,
        kind: Option<(Held, u64)>,
        properties: Option<(Held, u64)>,
        file_data: Option<(Held, u64)>,
        sets: &mut PropertySets,
    ) -> Read<ObjectOfASpace> {
        let (Some((Held::Here(kind), _)), Some((Held::Here(properties), references_at))) =
            (kind, properties)
        else {
            return Err(Unread::NotAsTheFormatHasIt);
        };
        let kind = Cursor::between(self.object, kind.offset, kind.end()).u32()?;
        let identities = identities_of(self.object, properties.offset, properties.end())?;
        sets.read(self.object, identities.set_at, properties.end())?;
        let file_data = match file_data {
            None => None,
            Some((Held::InTheBlob(blob), _)) => {
                Some(blob_at(&mut self.element(ElementKind::Blob, blob)?)?)
            }
            Some(_) => return Err(Unread::NotAsTheFormatHasIt),
        };
        let mut references = self.cursor_at(references_at);
        let objects = references.compact()?;
        for _ in 0..objects {
            references.id()?;
        }
        holds(identities.objects.count >= objects)?;
        let cells = references.compact()?;
        holds(
            identities
                .contexts
                .count
                .saturating_add(identities.spaces.count)
                == cells,
        )?;
        Ok(ObjectOfASpace {
            id,
            kind,
            references_at,
            properties,
            file_data,
            checked: Checked::NotYet,
            gathered: false,
            in_a_run: EmbeddedInARun::Nothing,
        })
    }
}
