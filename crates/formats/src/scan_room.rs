use crate::limits::Room;

pub trait ScanRoom {
    fn room(&self) -> Room;

    fn room_to_hold(&self) -> Option<u64>;

    fn hold(&self, bytes: u64);

    fn keep_beyond_a_handed_on_part(&self, bytes: u64);

    fn set_aside_for_later_views(&self, units: u64);

    fn take_up_what_was_set_aside(&self);
}
