use std::fmt;
use std::rc::Rc;

use debar_matching::{ByteWork, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};
use debar_platform::spill::{Shortage, SpillReadError, SpillSetupError, SpillWriteError};

use crate::limits::Limit;

pub trait ByteStore {
    fn produce(&self) -> Result<Box<dyn Production>, StoreError>;

    fn produce_out_of_memory(&self) -> Result<Box<dyn Production>, StoreError> {
        self.produce()
    }

    fn memory_it_can_give_back(&self) -> u64;

    fn give_back_memory(&self, bytes: u64);
}

pub fn write_within(
    production: &mut dyn Production,
    bytes: &[u8],
    most_written: u64,
) -> Result<(), StoreError> {
    let room = usize::try_from(most_written.saturating_sub(production.length()))
        .unwrap_or(usize::MAX)
        .min(bytes.len());
    production.write(bytes.get(..room).unwrap_or_default())
}

pub fn released_unfinished(production: Box<dyn Production>) {
    if production.kept_whole().is_err() {
        drop(production.finished());
    }
}

pub struct MeteredProduction {
    production: Box<dyn Production>,
    work: WorkMeter,
}

impl MeteredProduction {
    pub fn charging(work: WorkMeter, production: Box<dyn Production>) -> Box<dyn Production> {
        Box::new(Self { production, work })
    }
}

impl Production for MeteredProduction {
    fn write(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        charge_produced(&self.work, u64::try_from(bytes.len()).unwrap_or(u64::MAX))
            .map_err(|_| StoreError::WorkSpent)?;
        self.production.write(bytes)
    }

    fn length(&self) -> u64 {
        self.production.length()
    }

    fn read_back(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.production.read_back(offset, into)
    }

    fn kept_whole(&self) -> Result<(), &StoreFault> {
        self.production.kept_whole()
    }

    fn finished(self: Box<Self>) -> Rc<dyn ObjectBytes> {
        self.production.finished()
    }
}

pub struct DiscardedOutput {
    work: WorkMeter,
}

impl DiscardedOutput {
    #[must_use]
    pub const fn charging(work: WorkMeter) -> Self {
        Self { work }
    }

    pub fn discard(&self, length: u64) -> Result<(), InputError> {
        charge_produced(&self.work, length)
    }
}

fn charge_produced(work: &WorkMeter, length: u64) -> Result<(), InputError> {
    work.charge_bytes_within_the_budget(ByteWork::Decoded, length)
}

pub trait Production {
    fn write(&mut self, bytes: &[u8]) -> Result<(), StoreError>;

    fn length(&self) -> u64;

    fn read_back(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError>;

    fn kept_whole(&self) -> Result<(), &StoreFault>;

    fn finished(self: Box<Self>) -> Rc<dyn ObjectBytes>;
}

#[derive(Debug)]
pub enum StoreError {
    Refused(Limit),
    WorkSpent,
    Fault(StoreFault),
}

#[derive(Debug)]
pub enum StoreFault {
    SpillNotSetUp(SpillSetupError),
    SpillNotWritten(SpillWriteError),
    SpillUnreadable(SpillReadError),
    BoundExceeded { kept_bound: u64 },
    ProducedWhileProducing,
    BufferNotHeld,
    KeptTextReadOutOfPlace,
}

impl fmt::Display for StoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(limit) => write!(
                formatter,
                "the scan's byte store refused produced bytes at the limit {limit:?}"
            ),
            Self::WorkSpent => write!(
                formatter,
                "the scan time limit was reached while bytes were produced"
            ),
            Self::Fault(fault) => write!(formatter, "{fault}"),
        }
    }
}

impl StoreFault {
    #[must_use]
    pub fn shortage(&self) -> Option<Shortage> {
        match self {
            Self::SpillNotSetUp(error) => error.shortage(),
            Self::SpillNotWritten(SpillWriteError::DiskFull { .. }) => Some(Shortage::Disk),
            Self::SpillNotWritten(
                SpillWriteError::Failed { .. }
                | SpillWriteError::NotSealed(_)
                | SpillWriteError::SlotBeyondReach { .. },
            )
            | Self::SpillUnreadable(_)
            | Self::BoundExceeded { .. }
            | Self::ProducedWhileProducing
            | Self::BufferNotHeld
            | Self::KeptTextReadOutOfPlace => None,
        }
    }
}

impl fmt::Display for StoreFault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SpillNotSetUp(error) => write!(formatter, "cannot set the spill up: {error}"),
            Self::SpillNotWritten(error) => write!(formatter, "{error}"),
            Self::SpillUnreadable(error) => write!(
                formatter,
                "cannot read back produced bytes from the scan's spill: {error}"
            ),
            Self::BoundExceeded { kept_bound } => write!(
                formatter,
                "the scan kept more than its bound of {kept_bound} produced bytes, a defect in Debar"
            ),
            Self::ProducedWhileProducing => write!(
                formatter,
                "a format module began producing an object while another was being produced, a defect in Debar"
            ),
            Self::BufferNotHeld => write!(
                formatter,
                "a signature program reached a buffer the scan's byte store does not hold, a defect in Debar"
            ),
            Self::KeptTextReadOutOfPlace => write!(
                formatter,
                "a format module sought a character boundary outside the kept text it had loaded, a defect in Debar"
            ),
        }
    }
}

impl std::error::Error for StoreError {}

impl std::error::Error for StoreFault {}

#[cfg(test)]
pub struct StoreInMemory;

#[cfg(test)]
impl ByteStore for StoreInMemory {
    fn produce(&self) -> Result<Box<dyn Production>, StoreError> {
        Ok(Box::new(ProducedInMemory::default()))
    }

    fn memory_it_can_give_back(&self) -> u64 {
        0
    }

    fn give_back_memory(&self, _bytes: u64) {}
}

#[cfg(test)]
#[derive(Default)]
pub struct ProducedInMemory {
    pub bytes: Vec<u8>,
}

#[cfg(test)]
impl Production for ProducedInMemory {
    fn write(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        self.bytes.extend_from_slice(bytes);
        Ok(())
    }

    fn length(&self) -> u64 {
        u64::try_from(self.bytes.len()).unwrap_or(u64::MAX)
    }

    fn read_back(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.bytes.as_slice().read_at(offset, into)
    }

    fn kept_whole(&self) -> Result<(), &StoreFault> {
        Ok(())
    }

    fn finished(self: Box<Self>) -> Rc<dyn ObjectBytes> {
        Rc::new(KeptInMemory(self.bytes))
    }
}

#[cfg(test)]
struct KeptInMemory(Vec<u8>);

#[cfg(test)]
impl ObjectBytes for KeptInMemory {
    fn length(&self) -> u64 {
        u64::try_from(self.0.len()).unwrap_or(u64::MAX)
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.0.as_slice().read_at(offset, into)
    }
}
