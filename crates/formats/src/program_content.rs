use crate::byte_store::StoreError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanEnded;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admitted {
    Yes,
    PastALimit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandedBack {
    NothingWritten,
    KeptForALimit,
    Scanned,
    TooDeep,
}

pub trait ProgramContent {
    fn admits(&mut self, more_bytes: u64) -> Result<Admitted, ScanEnded>;

    fn write(&mut self, bytes: &[u8]) -> Result<(), StoreError>;

    fn hand_back(&mut self, state_held: u64) -> Result<HandedBack, ScanEnded>;
}

#[derive(Debug, Default)]
pub struct ContentCollected {
    pub written: Vec<u8>,
    pub handed_back: Vec<Vec<u8>>,
}

impl ProgramContent for ContentCollected {
    fn admits(&mut self, _more_bytes: u64) -> Result<Admitted, ScanEnded> {
        Ok(Admitted::Yes)
    }

    fn write(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        self.written.extend_from_slice(bytes);
        Ok(())
    }

    fn hand_back(&mut self, _state_held: u64) -> Result<HandedBack, ScanEnded> {
        if self.written.is_empty() {
            return Ok(HandedBack::NothingWritten);
        }
        self.handed_back.push(std::mem::take(&mut self.written));
        Ok(HandedBack::Scanned)
    }
}
