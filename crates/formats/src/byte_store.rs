use std::fmt;
use std::rc::Rc;

use debar_platform::input::ObjectBytes;
use debar_platform::spill::{SpillReadError, SpillSetupError, SpillWriteError};

use crate::limits::Limit;

pub trait ByteStore {
    fn produce(&self) -> Result<Box<dyn Production>, StoreError>;

    fn memory_it_can_give_back(&self) -> u64;

    fn give_back_memory(&self, bytes: u64);
}

pub trait Production {
    fn write(&mut self, bytes: &[u8]) -> Result<(), StoreError>;

    fn length(&self) -> u64;

    fn finished(self: Box<Self>) -> Rc<dyn ObjectBytes>;
}

#[derive(Debug)]
pub enum StoreError {
    Refused(Limit),
    Fault(StoreFault),
}

#[derive(Debug)]
pub enum StoreFault {
    SpillNotSetUp(SpillSetupError),
    SpillNotWritten(SpillWriteError),
    SpillUnreadable(SpillReadError),
    BoundExceeded { kept_bound: u64 },
    ProducedWhileProducing,
    SpillHeldByAnOuterScan,
}

impl fmt::Display for StoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(limit) => write!(
                formatter,
                "the scan's byte store refused produced bytes at the limit {limit:?}"
            ),
            Self::Fault(fault) => write!(formatter, "{fault}"),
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
            Self::SpillHeldByAnOuterScan => write!(
                formatter,
                "a scan started inside another scan on the same thread cannot spill while that scan holds the process's spill"
            ),
            Self::ProducedWhileProducing => write!(
                formatter,
                "a format module began producing an object while another was being produced, a defect in Debar"
            ),
        }
    }
}

impl std::error::Error for StoreError {}

impl std::error::Error for StoreFault {}
