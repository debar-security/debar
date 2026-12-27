use debar_matching::{Marking, PlacesMarked};
use debar_platform::input::InputError;

use crate::held_bytes::{BoundedMemory, GrowingRoom};

#[derive(Debug)]
pub enum WalkCutShort {
    Input(InputError),
    FoundNoRoom,
}

impl From<InputError> for WalkCutShort {
    fn from(error: InputError) -> Self {
        Self::Input(error)
    }
}

#[derive(Debug)]
pub struct WalkRoom(GrowingRoom);

impl WalkRoom {
    pub fn within(memory: &BoundedMemory) -> Self {
        Self(memory.growing_room())
    }

    pub fn grown_by(&mut self, bytes: u64) -> Result<(), WalkCutShort> {
        if self.0.grown_by(bytes) {
            Ok(())
        } else {
            Err(WalkCutShort::FoundNoRoom)
        }
    }

    pub fn shrunk_by(&mut self, bytes: u64) {
        self.0.shrunk_to(self.0.charged().saturating_sub(bytes));
    }

    pub fn mark(&mut self, places: &mut PlacesMarked, place: u64) -> Result<(), WalkCutShort> {
        match places.mark_where_held(place, &mut |bytes| self.0.grown_by(bytes)) {
            Marking::Done => Ok(()),
            Marking::FoundNoRoom => Err(WalkCutShort::FoundNoRoom),
        }
    }
}

pub fn left_some_out<T>(walked: Result<T, WalkCutShort>) -> Result<bool, InputError> {
    match walked {
        Ok(_) => Ok(false),
        Err(WalkCutShort::FoundNoRoom) => Ok(true),
        Err(WalkCutShort::Input(error)) => Err(error),
    }
}
