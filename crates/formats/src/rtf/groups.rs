use crate::rtf::embedded_objects::{EmbeddedObjects, FinishedObject};

pub const MOST_PAUSED_OBJECT_DATA: usize = 65_536;

#[derive(Debug, Default)]
pub struct Groups {
    object_word_seen: bool,
    current: Group,
    paused: Vec<Group>,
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
pub struct TooManyPausedObjectData;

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
    pub fn open_a_group(&mut self) -> Result<(), TooManyPausedObjectData> {
        if matches!(self.current.object_data, ObjectData::NotRead) {
            self.current.groups_opened_without_object_data = self
                .current
                .groups_opened_without_object_data
                .saturating_add(1);
            return Ok(());
        }
        if self.paused.len() >= MOST_PAUSED_OBJECT_DATA {
            return Err(TooManyPausedObjectData);
        }
        if let ObjectData::Read(Some(objects)) = &mut self.current.object_data {
            objects.pause();
        }
        self.paused.push(std::mem::take(&mut self.current));
        Ok(())
    }

    pub fn close_a_group(&mut self) -> AfterTheClose {
        let finished = self.finish_the_current_object();
        if self.current.groups_opened_without_object_data > 0 {
            self.current.groups_opened_without_object_data = self
                .current
                .groups_opened_without_object_data
                .saturating_sub(1);
            self.current.object_data = ObjectData::NotRead;
        } else if let Some(outer) = self.paused.pop() {
            self.current = outer;
        } else {
            *self = Self::default();
        }
        match finished {
            Some(finished) => AfterTheClose::Finished(finished),
            None => AfterTheClose::NothingFinished,
        }
    }

    pub fn object_word(&mut self) -> Option<FinishedObject> {
        let finished = self.object_data_ended_by_a_word();
        self.object_word_seen = true;
        finished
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
        match &mut self.current.object_data {
            ObjectData::NotRead => None,
            ObjectData::Read(objects) => Some(objects.get_or_insert_with(EmbeddedObjects::default)),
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
        let finished = match group.object_data {
            ObjectData::Read(objects) => objects.and_then(EmbeddedObjects::finished),
            ObjectData::NotRead => None,
        };
        finished.map_or(PausedObject::NothingFinished, PausedObject::Finished)
    }
}
