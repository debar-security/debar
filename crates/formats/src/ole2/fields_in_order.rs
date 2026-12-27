use debar_matching::{SetupWork, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};

use crate::ole2::compressed_container::{ContainerBytes, StreamedContainer};
use crate::pulled::Reading;

const BYTES_EXAMINED_IN_THE_TIME_OF_ONE_MORE_READ: u64 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteOrder {
    LittleEndian,
    BigEndian,
}

pub struct FieldsInOrder<S> {
    stream: StreamedContainer<S>,
    length: u64,
    pub at: u64,
    bytes_read: u64,
    work: WorkMeter,
}

impl<S: ObjectBytes> FieldsInOrder<S> {
    pub fn of(stream: S, work: WorkMeter) -> Self {
        Self {
            length: stream.length(),
            stream: StreamedContainer::new(stream, Reading::First),
            at: 0,
            bytes_read: 0,
            work,
        }
    }

    pub const fn length(&self) -> u64 {
        self.length
    }

    pub const fn bytes_read(&self) -> u64 {
        self.bytes_read
    }

    pub const fn skip(&mut self, bytes: u64) {
        self.at = self.at.saturating_add(bytes);
    }

    pub fn u8(&mut self) -> Result<Option<u8>, InputError> {
        Ok(self.bytes()?.map(|[byte]| byte))
    }

    pub fn u16(&mut self, order: ByteOrder) -> Result<Option<u16>, InputError> {
        Ok(self.bytes()?.map(|field| match order {
            ByteOrder::LittleEndian => u16::from_le_bytes(field),
            ByteOrder::BigEndian => u16::from_be_bytes(field),
        }))
    }

    pub fn u32(&mut self, order: ByteOrder) -> Result<Option<u32>, InputError> {
        Ok(self.bytes()?.map(|field| match order {
            ByteOrder::LittleEndian => u32::from_le_bytes(field),
            ByteOrder::BigEndian => u32::from_be_bytes(field),
        }))
    }

    pub fn bytes<const COUNT: usize>(&mut self) -> Result<Option<[u8; COUNT]>, InputError> {
        let mut field = [0u8; COUNT];
        Ok(self.fill(&mut field)?.then_some(field))
    }

    pub fn run_of(&mut self, count: u16) -> Result<Option<Vec<u8>>, InputError> {
        if !self.holds(u64::from(count)) {
            return Ok(None);
        }
        let mut run = vec![0u8; usize::from(count)];
        Ok(self.fill(&mut run)?.then_some(run))
    }

    fn holds(&self, bytes: u64) -> bool {
        self.at.saturating_add(bytes) <= self.length
    }

    fn fill(&mut self, field: &mut [u8]) -> Result<bool, InputError> {
        let is_held = self.holds(field.length());
        let bytes_read = if is_held { field.length() } else { 0 };
        self.bytes_read = self.bytes_read.saturating_add(bytes_read);
        self.work
            .charge_setup_within_the_budget(SetupWork::DocumentWalk {
                objects_read: 0,
                bytes_examined: bytes_read
                    .saturating_add(BYTES_EXAMINED_IN_THE_TIME_OF_ONE_MORE_READ),
                searches: 0,
            })?;
        if !is_held {
            return Ok(false);
        }
        for byte in field {
            let Some(read) = self.stream.byte(self.at)? else {
                return Ok(false);
            };
            *byte = read;
            self.at = self.at.saturating_add(1);
        }
        Ok(true)
    }
}
