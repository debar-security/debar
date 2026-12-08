use crate::limits::Room;

pub trait ScanRoom {
    fn room(&self) -> Room;

    fn room_to_hold(&self) -> Option<u64>;

    fn hold(&self, bytes: u64);
}
