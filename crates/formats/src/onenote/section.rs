use crate::charged_list::ChargedList;
use crate::held_bytes::BoundedMemory;
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::onenote::bytes::{CellId, Cursor, Id, Read, Unread, holds, room_was_found};
use crate::onenote::nodes::{Children, Expected, Field, Is, Taken, kinds, node, properties};
use crate::onenote::object_space::{
    Checked, EmbeddedInARun, Space, Store, charge_a_look_up, charge_an_ordering,
};
use crate::onenote::property_sets::{
    Form, Found, Identities, PropertySets, Referring, identities_of,
};

const UNITS_FOR_A_STEP: u64 = 4;
const UNITS_FOR_A_CHARACTER: u64 = 1;
const LAST_SHAPE_OF_A_TAG: u64 = 143;
const LAST_ALIGNMENT: u64 = 5;
const END_OF_A_LINE: u64 = 0x0002_0027;
const SPACE_IN_INK: u64 = 0x0002_0026;
const POINTS_THE_REFERENCE_HAS_NO_ROOM_FOR: u64 = 1 << 32;
const BYTES_OF_A_DIMENSION: u64 = 32;
const ACROSS: [u8; 16] = [
    0x8f, 0x6a, 0x8a, 0x59, 0xc0, 0x52, 0xa0, 0x4b, 0x93, 0xaf, 0xaf, 0x35, 0x74, 0x11, 0xa5, 0x61,
];
const DOWN: [u8; 16] = [
    0x75, 0x9f, 0x3f, 0xb5, 0xe0, 0x04, 0x98, 0x44, 0xa7, 0xee, 0xc3, 0x0d, 0xbb, 0x5a, 0x90, 0x11,
];
const CHARACTER_SETS: [u8; 19] = [
    0, 1, 2, 77, 128, 129, 130, 134, 136, 161, 162, 163, 177, 178, 186, 204, 222, 238, 255,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Check(Id, Expected),
    Runs(usize),
    Finish(usize),
    Fail,
    LeaveWithoutAnAnswer,
}

#[derive(Debug, Clone, Copy)]
struct Mapped {
    referring: bool,
    compact: u32,
    index: u64,
    to: CellId,
}

#[derive(Debug, Clone, Copy)]
struct Placed {
    window: ObjectWindow,
    from_the_last: (usize, usize),
}

pub struct FilesOfASection {
    files: ChargedList<Placed>,
}

impl FilesOfASection {
    pub fn len(&self) -> usize {
        self.files.len()
    }

    pub fn window(&self, at: usize) -> Option<ObjectWindow> {
        self.files.as_slice().get(at).map(|placed| placed.window)
    }

    fn in_the_order_of_the_reference(mut self, object: &Object<'_>) -> Read<Self> {
        charge_an_ordering(&object.work(), self.files.len().saturating_mul(2))?;
        self.files.sort_by_key(|placed| {
            let window = placed.window;
            (window.offset, window.length, placed.from_the_last)
        });
        self.files
            .join_neighbours(|before, next| before.window == next.window);
        self.files.sort_by_key(|placed| placed.from_the_last);
        Ok(self)
    }
}

pub fn files_of_a_section(object: &Object<'_>, memory: &BoundedMemory) -> Read<FilesOfASection> {
    let mut store = Store::of(object, memory)?;
    let mut reading = Reading {
        object,
        sets: PropertySets::within(memory),
        nested: PropertySets::within(memory),
        mapped: ChargedList::within(memory),
        memory: memory.clone(),
        identities: Identities::default(),
        spaces: Identities::default(),
    };
    let roots = store.read_its_index()?;
    let mut section = store.check_each_space(&roots, &mut reading.sets)?;
    let mut files = FilesOfASection {
        files: ChargedList::within(store.memory()),
    };
    let metadata = section.metadata.ok_or(Unread::NotAsTheFormatHasIt)?;
    reading.check(
        &mut section,
        &[(metadata, Expected::Exactly(kinds::SECTION_METADATA))],
    )?;
    let content = section.content.ok_or(Unread::NotAsTheFormatHasIt)?;
    reading.check(
        &mut section,
        &[(content, Expected::Exactly(kinds::SECTION))],
    )?;
    let mut all_series = ChargedList::within(store.memory());
    reading.open(&section, section.position_of(&object.work(), content)?)?;
    reading.each_reference(properties::ELEMENT_CHILDREN, &mut |series| {
        room_was_found(all_series.pushed(series))
    })?;
    let mut pages = ChargedList::within(store.memory());
    for series in all_series.as_slice() {
        let at = section.position_of(&object.work(), *series)?;
        let seen = section
            .objects
            .as_slice()
            .get(at)
            .is_some_and(|placed| placed.checked == Checked::Whole);
        reading.check(
            &mut section,
            &[(*series, Expected::Exactly(kinds::PAGE_SERIES))],
        )?;
        if seen {
            continue;
        }
        reading.open(&section, at)?;
        pages.clear();
        reading.each_page_space(&mut |cell| room_was_found(pages.pushed(cell)))?;
        for page in pages.as_slice() {
            let at = store.position_of_cell(*page)?;
            let read_already = store
                .cells
                .get_mut(at)
                .is_none_or(|cell| std::mem::replace(&mut cell.walked, true));
            if !read_already {
                holds(!roots.holds_the_section_itself(*page))?;
                let mut space = store.space_of(at, &mut reading.sets)?;
                reading.check_a_page(&mut space)?;
                reading.gather_from_a_page(&mut space, at, &mut files)?;
            }
        }
    }
    reading.number_pages_from_the_last(&mut store, &mut section, &all_series)?;
    place_from_the_last(&store, &mut files);
    files.in_the_order_of_the_reference(object)
}

fn place_from_the_last(store: &Store<'_, '_>, files: &mut FilesOfASection) {
    files.files.for_each_mut(|placed| {
        let (cell, file) = placed.from_the_last;
        let named_last = store
            .cells
            .as_slice()
            .get(cell)
            .and_then(|cell| cell.named_last);
        placed.from_the_last = (named_last.unwrap_or(usize::MAX), file);
    });
}

struct Reading<'a, 'o> {
    object: &'a Object<'o>,
    sets: PropertySets,
    nested: PropertySets,
    mapped: ChargedList<Mapped>,
    memory: BoundedMemory,
    identities: Identities,
    spaces: Identities,
}

impl Reading<'_, '_> {
    fn number_pages_from_the_last(
        &mut self,
        store: &mut Store<'_, '_>,
        section: &mut Space,
        all_series: &ChargedList<Id>,
    ) -> Read<()> {
        let mut from_the_last = ChargedList::within(&self.memory);
        for series in all_series.as_slice().iter().rev() {
            let at = section.position_of(&self.object.work(), *series)?;
            let gathered = section
                .objects
                .get_mut(at)
                .is_none_or(|placed| std::mem::replace(&mut placed.gathered, true));
            if !gathered {
                self.open(section, at)?;
                let first = from_the_last.len();
                self.each_page_space(&mut |cell| room_was_found(from_the_last.pushed(cell)))?;
                from_the_last.reverse_from(first);
            }
        }
        for (order, page) in from_the_last.as_slice().iter().enumerate() {
            let at = store.position_of_cell(*page)?;
            if let Some(cell) = store.cells.get_mut(at) {
                cell.named_last.get_or_insert(order);
            }
        }
        Ok(())
    }

    fn open(&mut self, space: &Space, at: usize) -> Read<()> {
        let Some(placed) = space.objects.as_slice().get(at).copied() else {
            return Err(Unread::NotAsTheFormatHasIt);
        };
        let window = placed.properties;
        let identities = identities_of(self.object, window.offset, window.end())?;
        self.sets
            .read(self.object, identities.set_at, window.end())?;
        self.identities = identities.objects;
        self.spaces = identities.spaces;
        self.mapped.clear();
        let mut to = Cursor::between(self.object, placed.references_at, u64::MAX);
        let mut from = Cursor::between(self.object, identities.objects.at, window.end());
        let objects = to.compact()?;
        for index in 0..objects {
            let mapped = Mapped {
                referring: false,
                compact: from.u32()?,
                index,
                to: (to.id()?, Id::default()),
            };
            room_was_found(self.mapped.pushed(mapped))?;
        }
        let mut contexts = Cursor::between(self.object, identities.contexts.at, window.end());
        let mut contexts_left = identities.contexts.count;
        let mut contexts_read = 0u64;
        let mut spaces = Cursor::between(self.object, identities.spaces.at, window.end());
        let mut spaces_read = 0u64;
        for _ in 0..to.compact()? {
            let cell = to.cell()?;
            if cell.1 == space.id {
                if contexts_left > 0 {
                    contexts_left = contexts_left.saturating_sub(1);
                    let mapped = Mapped {
                        referring: false,
                        compact: contexts.u32()?,
                        index: objects.saturating_add(contexts_read),
                        to: (cell.0, Id::default()),
                    };
                    contexts_read = contexts_read.saturating_add(1);
                    room_was_found(self.mapped.pushed(mapped))?;
                }
            } else if spaces_read < identities.spaces.count {
                let mapped = Mapped {
                    referring: true,
                    compact: spaces.u32()?,
                    index: spaces_read,
                    to: cell,
                };
                spaces_read = spaces_read.saturating_add(1);
                room_was_found(self.mapped.pushed(mapped))?;
            }
        }
        charge_an_ordering(&self.object.work(), self.mapped.len())?;
        self.mapped
            .sort_by_key(|mapped| (mapped.referring, mapped.compact, mapped.index));
        Ok(())
    }

    fn resolved(&self, to_a_space: bool, compact: u32, index: u64) -> Read<Option<CellId>> {
        charge_a_look_up(&self.object.work(), self.mapped.len())?;
        let mapped = self.mapped.as_slice();
        let first = mapped
            .partition_point(|entry| (entry.referring, entry.compact) < (to_a_space, compact));
        let same = |entry: &&Mapped| entry.referring == to_a_space && entry.compact == compact;
        let Some(only) = mapped.get(first).filter(same) else {
            return Ok(None);
        };
        if mapped
            .get(first.saturating_add(1))
            .is_none_or(|next| !same(&next))
        {
            return Ok(Some(only.to));
        }
        Ok(mapped
            .binary_search_by(|entry| {
                (entry.referring, entry.compact, entry.index).cmp(&(to_a_space, compact, index))
            })
            .ok()
            .and_then(|at| mapped.get(at))
            .map(|entry| entry.to))
    }

    fn compact_at(&self, of: Identities, place: u64) -> Read<Option<u32>> {
        if place >= of.count {
            return Ok(None);
        }
        let at = of.at.saturating_add(place.saturating_mul(4));
        Cursor::between(self.object, at, u64::MAX).u32().map(Some)
    }

    fn one_reference(&self, found: Found) -> Read<Option<Id>> {
        let place = self
            .sets
            .references_before(self.object, found, Referring::ToObjects)?;
        let compact = self
            .compact_at(self.identities, place)?
            .ok_or(Unread::NotAsTheFormatHasIt)?;
        Ok(self.resolved(false, compact, place)?.map(|cell| cell.0))
    }

    fn each_reference(&self, number: u32, each: &mut dyn FnMut(Id) -> Read<()>) -> Read<()> {
        let Some(found) = self.sets.find(number) else {
            return Ok(());
        };
        if found.form == Form::OneObject {
            return match self.one_reference(found)? {
                Some(id) => each(id),
                None => Ok(()),
            };
        }
        let first = self
            .sets
            .references_before(self.object, found, Referring::ToObjects)?;
        let end = first.saturating_add(found.value).min(self.identities.count);
        if first >= end {
            return Ok(());
        }
        let at = self.identities.at.saturating_add(first.saturating_mul(4));
        let mut compacts = Cursor::between(self.object, at, u64::MAX);
        for place in first..end {
            if let Some((id, _)) = self.resolved(false, compacts.u32()?, place)? {
                each(id)?;
            }
        }
        Ok(())
    }

    fn each_page_space(&self, each: &mut dyn FnMut(CellId) -> Read<()>) -> Read<()> {
        let Some(found) = self.sets.find(properties::PAGE_SPACES) else {
            return Ok(());
        };
        let first = self
            .sets
            .references_before(self.object, found, Referring::ToSpaces)?;
        let end = first.saturating_add(found.value).min(self.spaces.count);
        for (index, place) in (first..end).enumerate() {
            let Some(compact) = self.compact_at(self.spaces, place)? else {
                break;
            };
            let index = u64::try_from(index).unwrap_or(u64::MAX);
            if let Some(cell) = self.resolved(true, compact, index)? {
                each(cell)?;
            }
        }
        Ok(())
    }

    fn check_a_page(&mut self, space: &mut Space) -> Read<()> {
        let metadata = space.metadata.ok_or(Unread::NotAsTheFormatHasIt)?;
        self.check(
            space,
            &[(metadata, Expected::Exactly(kinds::PAGE_METADATA))],
        )?;
        let manifest = space.content.ok_or(Unread::NotAsTheFormatHasIt)?;
        self.check(
            space,
            &[(manifest, Expected::Exactly(kinds::PAGE_MANIFEST))],
        )
    }

    fn check(&mut self, space: &mut Space, wanted: &[(Id, Expected)]) -> Read<()> {
        let mut steps = ChargedList::within(&self.memory);
        for (id, expected) in wanted.iter().rev() {
            room_was_found(steps.pushed(Step::Check(*id, *expected)))?;
        }
        while let Some(step) = steps.pop() {
            self.object
                .work()
                .charge_within_the_budget(UNITS_FOR_A_STEP)?;
            match step {
                Step::Check(id, expected) => {
                    self.check_an_object(space, id, expected, &mut steps)?;
                }
                Step::Runs(at) => self.check_the_runs(space, at, &mut steps)?,
                Step::Finish(at) => {
                    if let Some(placed) = space.objects.get_mut(at) {
                        placed.checked = Checked::Whole;
                    }
                }
                Step::Fail => return Err(Unread::NotAsTheFormatHasIt),
                Step::LeaveWithoutAnAnswer => {
                    return Err(Unread::LeavesTheReferenceWithoutAnAnswer);
                }
            }
        }
        Ok(())
    }

    fn check_an_object(
        &mut self,
        space: &mut Space,
        id: Id,
        expected: Expected,
        steps: &mut ChargedList<Step>,
    ) -> Read<()> {
        let at = space.position_of(&self.object.work(), id)?;
        let Some(placed) = space.objects.get_mut(at) else {
            return Err(Unread::NotAsTheFormatHasIt);
        };
        let is_read = expected
            .is_read_as(placed.kind)
            .ok_or(Unread::NotAsTheFormatHasIt)?;
        if !is_read {
            return Ok(());
        }
        match placed.checked {
            Checked::Whole => return Ok(()),
            Checked::Begun => return Err(Unread::LeavesTheReferenceWithoutAnAnswer),
            Checked::NotYet => placed.checked = Checked::Begun,
        }
        let kind = placed.kind;
        holds(kind != kinds::EMBEDDED_FILE_CONTAINER || placed.file_data.is_some())?;
        let Some(node) = node(kind) else {
            return Ok(());
        };
        self.open(space, at)?;
        for field in node.fields {
            self.check_a_field(field)?;
        }
        if kind == kinds::PARAGRAPH_STYLE
            && let Some(placed) = space.objects.get_mut(at)
        {
            placed.in_a_run = self.embedded_in_a_run();
        }
        let first = steps.len();
        let followed = self.follow(at, kind, node.children, steps);
        steps.reverse_from(first.saturating_add(1).min(steps.len()));
        followed
    }

    fn follow(
        &mut self,
        at: usize,
        kind: u32,
        children: &[Children],
        steps: &mut ChargedList<Step>,
    ) -> Read<()> {
        room_was_found(steps.pushed(Step::Finish(at)))?;
        for children in children {
            let mut taken = 0u64;
            self.each_reference(children.number, &mut |id| {
                taken = taken.saturating_add(1);
                if children.taken == Taken::All || taken == 1 {
                    room_was_found(steps.pushed(Step::Check(id, children.expected)))?;
                }
                Ok(())
            })?;
            holds(children.taken != Taken::TheFirstWhichMustBeThere || taken > 0)?;
        }
        if kind == kinds::RICH_TEXT {
            room_was_found(steps.pushed(Step::Runs(at)))?;
        }
        self.each_definition_of_a_tag(&mut |id| {
            room_was_found(steps.pushed(Step::Check(
                id,
                Expected::Exactly(kinds::NOTE_TAG_DEFINITION),
            )))
        })
    }

    fn each_definition_of_a_tag(&mut self, each: &mut dyn FnMut(Id) -> Read<()>) -> Read<()> {
        let Some(tags) = self
            .sets
            .find(properties::NOTE_TAGS)
            .filter(|tags| tags.form == Form::Sets)
        else {
            return Ok(());
        };
        let first = self
            .sets
            .references_before(self.object, tags, Referring::ToObjects)?;
        let mut at = tags.at;
        for _ in 0..tags.value {
            at = self.nested.read(self.object, at, u64::MAX)?;
            let Some(definition) = self.nested.find(properties::NOTE_TAG_DEFINITION) else {
                continue;
            };
            let within =
                self.nested
                    .references_before(self.object, definition, Referring::ToObjects)?;
            let compact = self
                .compact_at(self.identities, first.saturating_add(within))?
                .ok_or(Unread::NotAsTheFormatHasIt)?;
            if let Some((id, _)) = self.resolved(false, compact, within)? {
                each(id)?;
            }
        }
        Ok(())
    }

    fn embedded_in_a_run(&self) -> EmbeddedInARun {
        let embedded = self
            .sets
            .find(properties::TEXT_RUN_IS_EMBEDDED)
            .is_some_and(|flag| flag.value != 0);
        if !embedded {
            return EmbeddedInARun::Nothing;
        }
        match self
            .sets
            .find(properties::EMBEDDED_OBJECT_TYPE)
            .map(|kind| kind.value)
        {
            None => EmbeddedInARun::Ink,
            Some(END_OF_A_LINE) => EmbeddedInARun::EndOfALine,
            Some(SPACE_IN_INK) => EmbeddedInARun::Space,
            Some(_) => EmbeddedInARun::Unknown,
        }
    }

    fn check_the_runs(
        &mut self,
        space: &Space,
        at: usize,
        steps: &mut ChargedList<Step>,
    ) -> Read<()> {
        self.open(space, at)?;
        let Some(runs) = self.sets.find(properties::TEXT_RUN_DATA) else {
            return Ok(());
        };
        let mut styles = ChargedList::within(&self.memory);
        self.each_reference(properties::TEXT_RUN_FORMATTING, &mut |id| {
            let at = space.position_of(&self.object.work(), id)?;
            let in_a_run = space
                .objects
                .as_slice()
                .get(at)
                .map_or(EmbeddedInARun::Nothing, |style| style.in_a_run);
            room_was_found(styles.pushed(in_a_run))
        })?;
        let mut ink = ChargedList::within(&self.memory);
        self.each_reference(properties::TEXT_RUN_DATA_OBJECT, &mut |id| {
            room_was_found(ink.pushed(id))
        })?;
        let first = steps.len();
        let mut inks_met = 0usize;
        let mut data_at = runs.at;
        for (_, in_a_run) in (0..runs.value).zip(styles.as_slice()) {
            data_at = self.nested.read(self.object, data_at, u64::MAX)?;
            let step = match in_a_run {
                EmbeddedInARun::Nothing | EmbeddedInARun::EndOfALine => continue,
                EmbeddedInARun::Space => {
                    if self.nested.find(properties::INK_SPACE_WIDTH).is_some()
                        && self.nested.find(properties::INK_SPACE_HEIGHT).is_some()
                    {
                        continue;
                    }
                    Step::Fail
                }
                EmbeddedInARun::Unknown => Step::Fail,
                EmbeddedInARun::Ink => {
                    if ink.len() == 0 {
                        continue;
                    }
                    let next = ink.as_slice().get(inks_met).copied();
                    inks_met = inks_met.saturating_add(1);
                    next.map_or(Step::LeaveWithoutAnAnswer, |id| {
                        Step::Check(id, Expected::Exactly(kinds::INK_DATA))
                    })
                }
            };
            room_was_found(steps.pushed(step))?;
        }
        steps.reverse_from(first);
        Ok(())
    }

    fn check_a_field(&mut self, field: &Field) -> Read<()> {
        match self.sets.find(field.number) {
            None => holds(!field.needed),
            Some(found) => self.check_a_value(found, field),
        }
    }

    fn check_a_value(&mut self, found: Found, field: &Field) -> Read<()> {
        let value = found.value;
        let form = match field.is {
            Is::Flag => Form::Bool,
            Is::U8 | Is::U8AtMost(_) | Is::Charset => Form::U8,
            Is::U16 | Is::TagShape => Form::U16,
            Is::U32 | Is::RecordMedia | Is::Alignment | Is::Colour => Form::U32,
            Is::U64 => Form::U64,
            Is::Text
            | Is::Identity
            | Is::Bytes
            | Is::Indents
            | Is::ListFormat
            | Is::InkPath
            | Is::InkDimensions => Form::Bytes,
            Is::Object => Form::OneObject,
            Is::Objects => Form::Objects,
            Is::Spaces => Form::Spaces,
            Is::SetsOf(_) => Form::Sets,
        };
        holds(found.form == form)?;
        match field.is {
            Is::Flag
            | Is::U8
            | Is::U16
            | Is::U32
            | Is::U64
            | Is::Bytes
            | Is::Objects
            | Is::Spaces => Ok(()),
            Is::U8AtMost(most) => holds(value <= u64::from(most)),
            Is::Charset => holds(CHARACTER_SETS.iter().any(|set| u64::from(*set) == value)),
            Is::TagShape => the_reference_has_an_answer(value <= LAST_SHAPE_OF_A_TAG),
            Is::RecordMedia => holds(value == 1 || value == 2),
            Is::Alignment => holds(value >> 31 & 1 != 0 || value & 0b111 <= LAST_ALIGNMENT),
            Is::Colour => holds(matches!(value >> 24, 0 | 0xff)),
            Is::Identity => holds(value >= 16),
            Is::ListFormat => the_reference_has_an_answer(value >= 2),
            Is::Indents => {
                holds(value >= 4)?;
                let count = u64::from(self.value_of(found).u8()?);
                holds(value >= count.saturating_mul(4).saturating_add(4))
            }
            Is::Text => self.check_a_text(found),
            Is::Object => {
                let resolved = self.one_reference(found)?;
                holds(!field.needed || resolved.is_some())
            }
            Is::SetsOf(fields) => self.check_each_set(found, fields),
            Is::InkPath => self.check_a_path(found),
            Is::InkDimensions => self.check_the_dimensions(found),
        }
    }

    fn value_of(&self, found: Found) -> Cursor<'_, '_> {
        Cursor::between(self.object, found.at, found.at.saturating_add(found.value))
    }

    fn check_a_text(&self, found: Found) -> Read<()> {
        let mut text = self.value_of(found);
        let mut half_of_a_pair = false;
        while text.left() >= 2 {
            self.object
                .work()
                .charge_within_the_budget(UNITS_FOR_A_CHARACTER)?;
            let character = text.u16()?;
            let second_half = (0xdc00..0xe000).contains(&character);
            the_reference_has_an_answer(half_of_a_pair == second_half)?;
            half_of_a_pair = (0xd800..0xdc00).contains(&character);
            if character == 0 {
                break;
            }
        }
        the_reference_has_an_answer(!half_of_a_pair)
    }

    fn check_each_set(&mut self, found: Found, fields: &[Field]) -> Read<()> {
        let mut at = found.at;
        for _ in 0..found.value {
            at = self.nested.read(self.object, at, u64::MAX)?;
            for field in fields {
                match self.nested.find(field.number) {
                    None => holds(!field.needed)?,
                    Some(value) => holds(
                        value.form
                            == match field.is {
                                Is::U16 => Form::U16,
                                _ => Form::U32,
                            },
                    )?,
                }
            }
            if found.is(properties::NOTE_TAGS)
                && let Some(definition) = self.nested.find(properties::NOTE_TAG_DEFINITION)
            {
                holds(definition.form == Form::OneObject)?;
            }
        }
        Ok(())
    }

    fn check_a_path(&self, found: Found) -> Read<()> {
        let mut path = self.value_of(found);
        let mut points = 0u64;
        let mut shift = 0u32;
        while path.left() > 0 {
            let byte = path.u8()?;
            points |= u64::from(byte & 0x7f).wrapping_shl(shift);
            shift = shift.wrapping_add(7);
            if byte & 0x80 == 0 {
                break;
            }
        }
        the_reference_has_an_answer(points >> 1 <= POINTS_THE_REFERENCE_HAS_NO_ROOM_FOR)
    }

    fn check_the_dimensions(&self, found: Found) -> Read<()> {
        let mut dimensions = self.value_of(found);
        let mut across = false;
        let mut down = false;
        while dimensions.left() >= BYTES_OF_A_DIMENSION && !(across && down) {
            let dimension: [u8; 16] = dimensions.take()?;
            across |= dimension == ACROSS;
            down |= dimension == DOWN;
            dimensions.skip(16)?;
        }
        holds(across && down)
    }

    fn gather_from_a_page(
        &mut self,
        space: &mut Space,
        cell: usize,
        files: &mut FilesOfASection,
    ) -> Read<()> {
        let work = self.object.work();
        let manifest = space.content.ok_or(Unread::NotAsTheFormatHasIt)?;
        self.open(space, space.position_of(&work, manifest)?)?;
        let mut page = None;
        self.each_reference(properties::CONTENT_CHILDREN, &mut |id| {
            page.get_or_insert(id);
            Ok(())
        })?;
        let mut waiting = ChargedList::within(&self.memory);
        room_was_found(waiting.pushed(page.ok_or(Unread::NotAsTheFormatHasIt)?))?;
        while let Some(id) = waiting.pop() {
            work.charge_within_the_budget(UNITS_FOR_A_STEP)?;
            let at = space.position_of(&work, id)?;
            let Some(placed) = space.objects.get_mut(at) else {
                continue;
            };
            let (number, kind_of_a_child) = match placed.kind {
                kinds::PAGE => (properties::ELEMENT_CHILDREN, kinds::OUTLINE),
                kinds::OUTLINE => (properties::ELEMENT_CHILDREN, kinds::OUTLINE_ELEMENT),
                kinds::OUTLINE_ELEMENT => (properties::CONTENT_CHILDREN, kinds::EMBEDDED_FILE),
                kinds::EMBEDDED_FILE => (
                    properties::EMBEDDED_FILE_CONTAINER,
                    kinds::EMBEDDED_FILE_CONTAINER,
                ),
                _ => {
                    if let Some(window) = placed.file_data {
                        let from_the_last = (cell, files.len());
                        room_was_found(files.files.pushed(Placed {
                            window,
                            from_the_last,
                        }))?;
                    }
                    continue;
                }
            };
            if std::mem::replace(&mut placed.gathered, true) {
                continue;
            }
            self.open(space, at)?;
            self.each_reference(number, &mut |child| {
                let at = space.position_of(&work, child)?;
                let wanted = space
                    .objects
                    .as_slice()
                    .get(at)
                    .is_some_and(|child| child.kind == kind_of_a_child);
                if wanted {
                    room_was_found(waiting.pushed(child))?;
                }
                Ok(())
            })?;
        }
        Ok(())
    }
}

fn the_reference_has_an_answer(it_has: bool) -> Read<()> {
    if it_has {
        Ok(())
    } else {
        Err(Unread::LeavesTheReferenceWithoutAnAnswer)
    }
}
