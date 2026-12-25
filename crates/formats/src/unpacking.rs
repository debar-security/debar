use debar_matching::{ByteWork, WorkMeter};
use debar_platform::input::InputError;

use crate::byte_store::Production;
use crate::context::ModuleContext;
use crate::deflate_decoder::{DeflateDecoder, DeflateStop};
use crate::limits::Limit;
use crate::module::ModuleError;

const WRITTEN_AT_ONCE: usize = 8 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnpackingEnd {
    AsTheFormatEndsIt,
    Damaged,
    InputRanOut,
    PastTheMostWritten,
}

pub struct Unpacking<'p> {
    decoder: DeflateDecoder,
    work: WorkMeter,
    production: &'p mut dyn Production,
    fresh: Vec<u8>,
    waiting: Vec<u8>,
    most_written: u64,
    ended: Option<UnpackingEnd>,
    pub input_after_the_end: u64,
}

impl<'p> Unpacking<'p> {
    pub fn new(
        decoder: DeflateDecoder,
        most_written: Option<u64>,
        production: &'p mut dyn Production,
        work: WorkMeter,
    ) -> Self {
        Self {
            decoder,
            work,
            production,
            fresh: Vec::new(),
            waiting: Vec::new(),
            most_written: most_written.unwrap_or(u64::MAX),
            ended: None,
            input_after_the_end: 0,
        }
    }

    pub fn read(&mut self, input: &[u8]) -> Result<(), ModuleError> {
        let mut rest = input;
        while self.ended.is_none() {
            self.fresh.clear();
            let room = WRITTEN_AT_ONCE.saturating_sub(self.waiting.len());
            let decoded = self.decoder.decode(rest, &mut self.fresh, room);
            rest = rest.get(decoded.used..).unwrap_or_default();
            self.keep_the_fresh()?;
            match decoded.stop {
                DeflateStop::OutputFull => {}
                DeflateStop::InputShort => return Ok(()),
                DeflateStop::StreamEnd => self.end(UnpackingEnd::AsTheFormatEndsIt),
                DeflateStop::Corrupt | DeflateStop::NeedsADictionary => {
                    self.end(UnpackingEnd::Damaged);
                }
                DeflateStop::WorkSpent => return Err(InputError::WorkSpent.into()),
            }
        }
        self.input_after_the_end = self
            .input_after_the_end
            .saturating_add(u64::try_from(rest.len()).unwrap_or(u64::MAX));
        Ok(())
    }

    pub fn produced(&self) -> u64 {
        self.production
            .length()
            .saturating_add(u64::try_from(self.waiting.len()).unwrap_or(u64::MAX))
    }

    pub const fn has_ended(&self) -> bool {
        self.ended.is_some()
    }

    pub fn finish(self) -> Result<UnpackingEnd, ModuleError> {
        self.production.write(&self.waiting)?;
        Ok(self.ended.unwrap_or(UnpackingEnd::InputRanOut))
    }

    fn end(&mut self, end: UnpackingEnd) {
        self.ended.get_or_insert(end);
    }

    fn keep_the_fresh(&mut self) -> Result<(), ModuleError> {
        self.work.charge_bytes_within_the_budget(
            ByteWork::Decoded,
            u64::try_from(self.fresh.len()).unwrap_or(u64::MAX),
        )?;
        self.waiting.extend_from_slice(&self.fresh);
        if self.produced() > self.most_written {
            self.waiting.clear();
            self.end(UnpackingEnd::PastTheMostWritten);
        } else if self.waiting.len() >= WRITTEN_AT_ONCE {
            self.production.write(&self.waiting)?;
            self.waiting.clear();
        }
        Ok(())
    }
}

pub fn name_the_end(ended: UnpackingEnd, context: &mut ModuleContext) {
    match ended {
        UnpackingEnd::AsTheFormatEndsIt => {}
        UnpackingEnd::Damaged | UnpackingEnd::InputRanOut => {
            context.reached_silently(Limit::DamagedStructure);
        }
        UnpackingEnd::PastTheMostWritten => context.reached_silently(Limit::LargestFile),
    }
}
