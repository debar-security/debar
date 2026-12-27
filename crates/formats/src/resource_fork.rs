use debar_platform::input::{InputError, ObjectBytes};

use crate::module::ObjectWindow;
use crate::object::Object;

const HEADER_BYTES: usize = 16;
const TYPE_LIST_PLACE_AT: u64 = 24;
const TYPE_BYTES: usize = 8;
const REFERENCE_BYTES: usize = 12;
const LENGTH_BYTES: u64 = 4;
const UNITS_FOR_A_RESOURCE: u64 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Resource {
    pub kind: [u8; 4],
    pub data: ObjectWindow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NextResource {
    Found(Resource),
    Damaged,
    NoMore,
}

pub struct ResourceFork<'o> {
    fork: Object<'o>,
    data_at: u64,
    types_at: u64,
    types_left: u32,
    next_type_at: u64,
    kind: [u8; 4],
    references_left: u32,
    next_reference_at: u64,
    damaged: bool,
}

impl<'o> ResourceFork<'o> {
    pub fn of(fork: Object<'o>) -> Result<Self, InputError> {
        let mut read = Self {
            fork,
            data_at: 0,
            types_at: 0,
            types_left: 0,
            next_type_at: 0,
            kind: [0; 4],
            references_left: 0,
            next_reference_at: 0,
            damaged: false,
        };
        let Some(header) = read.bytes::<HEADER_BYTES>(0)? else {
            read.damaged = true;
            return Ok(read);
        };
        let [d0, d1, d2, d3, m0, m1, m2, m3, ..] = header;
        read.data_at = u64::from(u32::from_be_bytes([d0, d1, d2, d3]));
        let map_at = u64::from(u32::from_be_bytes([m0, m1, m2, m3]));
        let Some(place) = read.bytes::<2>(map_at.saturating_add(TYPE_LIST_PLACE_AT))? else {
            read.damaged = true;
            return Ok(read);
        };
        read.types_at = map_at.saturating_add(u64::from(u16::from_be_bytes(place)));
        let Some(count) = read.bytes::<2>(read.types_at)? else {
            read.damaged = true;
            return Ok(read);
        };
        read.types_left = counted_less_one(count);
        read.next_type_at = read.types_at.saturating_add(2);
        Ok(read)
    }

    pub const fn first_in_its_data_at(&self) -> u64 {
        self.data_at.saturating_add(LENGTH_BYTES)
    }

    pub fn next(&mut self) -> Result<NextResource, InputError> {
        loop {
            if self.damaged {
                self.damaged = false;
                self.types_left = 0;
                self.references_left = 0;
                return Ok(NextResource::Damaged);
            }
            self.fork
                .work()
                .charge_within_the_budget(UNITS_FOR_A_RESOURCE)?;
            if self.references_left > 0 {
                self.references_left = self.references_left.saturating_sub(1);
                return self.next_reference();
            }
            if self.types_left == 0 {
                return Ok(NextResource::NoMore);
            }
            self.types_left = self.types_left.saturating_sub(1);
            let Some(entry) = self.bytes::<TYPE_BYTES>(self.next_type_at)? else {
                self.damaged = true;
                continue;
            };
            let [k0, k1, k2, k3, c0, c1, p0, p1] = entry;
            self.next_type_at = self.next_type_at.saturating_add(entry.length());
            self.kind = [k0, k1, k2, k3];
            self.references_left = counted_less_one([c0, c1]);
            self.next_reference_at = self
                .types_at
                .saturating_add(u64::from(u16::from_be_bytes([p0, p1])));
        }
    }

    fn next_reference(&mut self) -> Result<NextResource, InputError> {
        let Some(reference) = self.bytes::<REFERENCE_BYTES>(self.next_reference_at)? else {
            self.damaged = true;
            return Ok(self.next_after_damage());
        };
        self.next_reference_at = self.next_reference_at.saturating_add(reference.length());
        let [_, _, _, _, _, p0, p1, p2, ..] = reference;
        let at = self
            .data_at
            .saturating_add(u64::from(u32::from_be_bytes([0, p0, p1, p2])));
        let Some(length) = self.bytes::<4>(at)? else {
            return Ok(NextResource::Damaged);
        };
        let data = ObjectWindow {
            offset: at.saturating_add(LENGTH_BYTES),
            length: u64::from(u32::from_be_bytes(length)),
        };
        if data.end() > self.fork.length() {
            return Ok(NextResource::Damaged);
        }
        Ok(NextResource::Found(Resource {
            kind: self.kind,
            data,
        }))
    }

    const fn next_after_damage(&mut self) -> NextResource {
        self.damaged = false;
        self.types_left = 0;
        self.references_left = 0;
        NextResource::Damaged
    }

    fn bytes<const LENGTH: usize>(&self, at: u64) -> Result<Option<[u8; LENGTH]>, InputError> {
        let mut bytes = [0u8; LENGTH];
        if at
            .checked_add(bytes.length())
            .is_none_or(|end| end > self.fork.length())
        {
            return Ok(None);
        }
        self.fork.read_at(at, &mut bytes)?;
        Ok(Some(bytes))
    }
}

fn counted_less_one(count: [u8; 2]) -> u32 {
    u32::from(u16::from_be_bytes(count).wrapping_add(1))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use debar_matching::WorkMeter;

    use super::*;

    #[test]
    fn each_resource_is_charged_however_many_name_the_same_data() {
        let mut fork = vec![0u8; 256];
        fork.extend_from_slice(&[0; 4]);
        fork[..4].copy_from_slice(&256u32.to_be_bytes());
        fork[4..8].copy_from_slice(&260u32.to_be_bytes());
        fork.resize(284, 0);
        fork.extend_from_slice(&28u16.to_be_bytes());
        fork.resize(288, 0);
        fork.extend_from_slice(&0u16.to_be_bytes());
        fork.extend_from_slice(b"TEXT\x01\xf3\x00\x0a");
        fork.extend_from_slice(&[0; 12].repeat(500));
        let work = WorkMeter::unlimited();
        let mut resources = ResourceFork::of(Object::held(fork, work.clone())).unwrap();
        for _ in 0..500 {
            assert!(matches!(resources.next().unwrap(), NextResource::Found(_)));
        }
        assert!(matches!(resources.next().unwrap(), NextResource::NoMore));
        assert!(work.spent() >= 500 * UNITS_FOR_A_RESOURCE);
    }
}
