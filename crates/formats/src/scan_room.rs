use crate::limits::Room;

pub trait ScanRoom {
    fn room(&self) -> Room;

    fn room_to_hold(&self) -> Option<u64>;

    fn hold(&self, bytes: u64);

    fn keep_beyond_a_handed_on_part(&self, bytes: u64);
}
