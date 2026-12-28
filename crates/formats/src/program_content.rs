use debar_image::ContentScannedAs;
use debar_platform::input::{InputError, ObjectBytes as _};

use crate::byte_store::StoreError;
use crate::limits::Limit;
use crate::signature_program::FinishedScripts;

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
    PassedOver { length: u64 },
}

pub trait ProgramContent {
    fn admits(&mut self, more_bytes: u64) -> Result<Admitted, ScanEnded>;

    fn write(&mut self, bytes: &[u8]) -> Result<(), StoreError>;

    fn hand_back(&mut self, state_held: u64) -> Result<HandedBack, ScanEnded>;

    fn scan_what_is_handed_back_as(&mut self, scanned_as: ContentScannedAs);

    fn length_to_read(&self) -> u64;

    fn start_reading(&mut self);

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError>;

    fn stop_reading(&mut self);

    fn admits_scripts(&mut self, length: u64) -> Result<Admitted, ScanEnded>;

    fn admits_one_more_finished_script(&mut self) -> Result<Admitted, ScanEnded>;

    fn a_script_reached(&mut self, limit: Limit) -> Result<(), ScanEnded>;

    fn scripts_finished(&mut self, scripts: FinishedScripts);
}

#[derive(Debug, Default)]
pub struct ContentCollected {
    pub written: Vec<u8>,
    pub handed_back: Vec<(ContentScannedAs, Vec<u8>)>,
    pub scripts: Vec<u8>,
    pub limits_of_scripts: Vec<Limit>,
    scanned_as: ContentScannedAs,
    is_read: bool,
    read_since_handed_back: Option<usize>,
}

impl ContentCollected {
    fn to_read(&self) -> &[u8] {
        self.read_since_handed_back
            .and_then(|at| self.handed_back.get(at))
            .map_or(&self.written, |(_, bytes)| bytes)
    }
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
        let written = std::mem::take(&mut self.written);
        if self.scanned_as == ContentScannedAs::Nothing {
            return Ok(HandedBack::PassedOver {
                length: written.as_slice().length(),
            });
        }
        if self.is_read {
            self.read_since_handed_back
                .get_or_insert(self.handed_back.len());
        }
        self.handed_back.push((self.scanned_as, written));
        Ok(HandedBack::Scanned)
    }

    fn scan_what_is_handed_back_as(&mut self, scanned_as: ContentScannedAs) {
        self.scanned_as = scanned_as;
    }

    fn length_to_read(&self) -> u64 {
        self.to_read().length()
    }

    fn start_reading(&mut self) {
        self.is_read = true;
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.to_read().read_at(offset, into)
    }

    fn stop_reading(&mut self) {
        self.is_read = false;
        self.read_since_handed_back = None;
    }

    fn admits_scripts(&mut self, _length: u64) -> Result<Admitted, ScanEnded> {
        Ok(Admitted::Yes)
    }

    fn admits_one_more_finished_script(&mut self) -> Result<Admitted, ScanEnded> {
        Ok(Admitted::Yes)
    }

    fn a_script_reached(&mut self, limit: Limit) -> Result<(), ScanEnded> {
        self.limits_of_scripts.push(limit);
        Ok(())
    }

    fn scripts_finished(&mut self, scripts: FinishedScripts) {
        self.scripts = scripts.into_pieces().concat();
    }
}
