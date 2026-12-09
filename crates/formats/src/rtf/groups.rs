use crate::rtf::embedded_objects::{EmbeddedObjects, FinishedObject};
use crate::rtf::stored_native::StoredNative;

#[derive(Debug, Default)]
pub struct Groups {
    object_word_seen: bool,
    current: Group,
    paused: Vec<Group>,
    open_inside_object_data: u64,
    open_production_at_depth: Option<usize>,
}

#[derive(Debug, Default)]
struct Group {
    object_data: ObjectData,
    groups_opened_without_object_data: u64,
}

#[derive(Debug, Default)]
enum ObjectData {
    #[default]
    NotRead,
    Read(Option<EmbeddedObjects>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TooManyGroupsInsideObjectData;

const FEWEST_RECORDS_KEPT: usize = 4;

fn bytes_of_records(records: usize) -> u64 {
    u64::try_from(records.saturating_mul(std::mem::size_of::<Group>())).unwrap_or(u64::MAX)
}

impl Group {
    fn stored_native(&mut self) -> Option<&mut StoredNative> {
        match &mut self.object_data {
            ObjectData::Read(Some(objects)) => objects.stored_native(),
            ObjectData::Read(None) | ObjectData::NotRead => None,
        }
    }
}

pub enum PausedObject {
    Finished(FinishedObject),
    NothingFinished,
    NoneLeft,
}

pub enum AfterTheClose {
    Finished(FinishedObject),
    NothingFinished,
}

impl Groups {
    pub fn has_depth_for_one_more_group(&self, deepest: u64) -> bool {
        !self.inside_object_data() || self.open_inside_object_data < deepest
    }

    pub fn open_a_group(&mut self, deepest: u64) -> Result<(), TooManyGroupsInsideObjectData> {
        if !self.has_depth_for_one_more_group(deepest) {
            return Err(TooManyGroupsInsideObjectData);
        }
        if self.inside_object_data() {
            self.open_inside_object_data = self.open_inside_object_data.saturating_add(1);
        }
        if matches!(self.current.object_data, ObjectData::NotRead) {
            self.current.groups_opened_without_object_data = self
                .current
                .groups_opened_without_object_data
                .saturating_add(1);
            return Ok(());
        }
        if self.paused.len() == self.paused.capacity() {
            self.paused
                .reserve_exact(self.records_once_grown().saturating_sub(self.paused.len()));
        }
        self.paused.push(std::mem::take(&mut self.current));
        Ok(())
    }

    pub fn close_a_group(&mut self) -> AfterTheClose {
        let finished = self.finish_the_current_object();
        if !self.paused.is_empty() {
            self.open_inside_object_data = self.open_inside_object_data.saturating_sub(1);
        }
        if self.current.groups_opened_without_object_data > 0 {
            self.current.groups_opened_without_object_data = self
                .current
                .groups_opened_without_object_data
                .saturating_sub(1);
            self.current.object_data = ObjectData::NotRead;
        } else if let Some(outer) = self.paused.pop() {
            self.current = outer;
            self.give_back_unused_records();
        } else {
            *self = Self::default();
        }
        match finished {
            Some(finished) => AfterTheClose::Finished(finished),
            None => AfterTheClose::NothingFinished,
        }
    }

    pub fn bytes_of_records_kept(&self) -> u64 {
        bytes_of_records(self.paused.capacity())
    }

    pub fn bytes_of_records_kept_once_one_more_is_opened(&self) -> u64 {
        if self.paused.len() < self.paused.capacity() {
            return self.bytes_of_records_kept();
        }
        bytes_of_records(self.records_once_grown())
    }

    fn records_once_grown(&self) -> usize {
        self.paused
            .capacity()
            .saturating_mul(2)
            .max(FEWEST_RECORDS_KEPT)
    }

    fn give_back_unused_records(&mut self) {
        let capacity = self.paused.capacity();
        if self.paused.is_empty() {
            self.paused = Vec::new();
        } else if capacity > FEWEST_RECORDS_KEPT && self.paused.len() <= capacity / 4 {
            self.paused.shrink_to(capacity / 2);
        }
    }

    pub const fn opening_a_group_keeps_a_record(&self) -> bool {
        !matches!(self.current.object_data, ObjectData::NotRead)
    }

    pub fn inside_object_data(&self) -> bool {
        !self.paused.is_empty() || matches!(self.current.object_data, ObjectData::Read(_))
    }

    pub fn object_word(&mut self) -> Option<FinishedObject> {
        let finished = self.object_data_ended_by_a_word();
        self.object_word_seen = true;
        finished
    }

    pub const fn object_data_words_start_object_data(&self) -> bool {
        self.object_word_seen
    }

    pub fn object_data_word(&mut self) -> Option<FinishedObject> {
        let finished = self.object_data_ended_by_a_word();
        if self.object_word_seen && matches!(self.current.object_data, ObjectData::NotRead) {
            self.current.object_data = ObjectData::Read(None);
        }
        finished
    }

    fn object_data_ended_by_a_word(&mut self) -> Option<FinishedObject> {
        let ObjectData::Read(Some(_)) = &self.current.object_data else {
            return None;
        };
        let finished = self.finish_the_current_object();
        self.current.object_data = ObjectData::NotRead;
        finished
    }

    pub fn object_data_being_read(&mut self) -> Option<&mut EmbeddedObjects> {
        self.object_data_being_read_beside_the_open_production().0
    }

    pub fn object_data_being_read_beside_the_open_production(
        &mut self,
    ) -> (Option<&mut EmbeddedObjects>, Option<&mut StoredNative>) {
        let paused_holder = self
            .open_production_at_depth
            .and_then(|depth| self.paused.get_mut(depth))
            .and_then(Group::stored_native);
        let current = match &mut self.current.object_data {
            ObjectData::NotRead => None,
            ObjectData::Read(objects) => Some(objects.get_or_insert_with(EmbeddedObjects::default)),
        };
        (current, paused_holder)
    }

    pub fn note_the_open_production(&mut self) {
        if self
            .current
            .stored_native()
            .is_some_and(|stored| stored.holds_the_open_production())
        {
            self.open_production_at_depth = Some(self.paused.len());
        }
    }

    pub fn close_the_open_production(&mut self) {
        let Some(depth) = self.open_production_at_depth.take() else {
            return;
        };
        let group = if depth == self.paused.len() {
            Some(&mut self.current)
        } else {
            self.paused.get_mut(depth)
        };
        if let Some(stored) = group.and_then(Group::stored_native) {
            stored.close_the_open_piece();
        }
    }

    pub fn finish_the_current_object(&mut self) -> Option<FinishedObject> {
        match &mut self.current.object_data {
            ObjectData::Read(objects) => objects.take().and_then(EmbeddedObjects::finished),
            ObjectData::NotRead => None,
        }
    }

    pub fn finish_the_innermost_paused_object(&mut self) -> PausedObject {
        let Some(group) = self.paused.pop() else {
            return PausedObject::NoneLeft;
        };
        self.give_back_unused_records();
        let finished = match group.object_data {
            ObjectData::Read(objects) => objects.and_then(EmbeddedObjects::finished),
            ObjectData::NotRead => None,
        };
        finished.map_or(PausedObject::NothingFinished, PausedObject::Finished)
    }
}
