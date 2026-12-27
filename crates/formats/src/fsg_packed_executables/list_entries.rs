use debar_matching::{DecodingWork, UnpackingStep, UnpackingSteps};
use debar_platform::input::{InputError, ObjectBytes};

use crate::object::Object;

const BYTES_READ_TOGETHER: u64 = 4096;

pub struct ListEntries<'c, 'o> {
    object: &'c Object<'o>,
    read_from: u64,
    read: Vec<u8>,
}

impl<'c, 'o> ListEntries<'c, 'o> {
    pub const fn of(object: &'c Object<'o>) -> Self {
        Self {
            object,
            read_from: 0,
            read: Vec::new(),
        }
    }

    pub fn entry_at<const BYTES: usize>(
        &mut self,
        at: u64,
    ) -> Result<Option<[u8; BYTES]>, InputError> {
        if let Some(entry) = self.already_read(at) {
            return Ok(Some(entry));
        }
        let left = self.object.length().saturating_sub(at);
        let length = usize::try_from(left.min(BYTES_READ_TOGETHER)).unwrap_or(0);
        if length < BYTES {
            return Ok(None);
        }
        let mut steps = UnpackingSteps::default();
        let entries = length.checked_div(BYTES).unwrap_or(0);
        steps.take(
            UnpackingStep::PlaceLookedAt,
            u64::try_from(entries).unwrap_or(u64::MAX),
        );
        self.object
            .work()
            .charge_decoding_within_the_budget(DecodingWork::Unpacked(steps))?;
        self.read.resize(length, 0);
        self.object.read_at(at, &mut self.read)?;
        self.read_from = at;
        Ok(self.already_read(at))
    }

    fn already_read<const BYTES: usize>(&self, at: u64) -> Option<[u8; BYTES]> {
        let start = usize::try_from(at.checked_sub(self.read_from)?).ok()?;
        let end = start.checked_add(BYTES)?;
        self.read.get(start..end)?.try_into().ok()
    }
}
