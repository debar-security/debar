use debar_platform::input::{InputError, ObjectBytes};

use crate::byte_store::Production;
use crate::context::ModuleContext;
use crate::deflate_decoder::{DeflateDecoder, DeflateStop};
use crate::install_shield::inflated_bytes::charge_inflated;
use crate::limits::Limit;
use crate::module::{ModuleError, ObjectWindow};
use crate::object::Object;

const LENGTH_BYTES: u64 = 2;
const OUTPUT_AT_ONCE: usize = 65_536;
const UNITS_FOR_A_CHUNK: u64 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetFile {
    Whole,
    Failed,
    LeftOutUnder(Limit),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Chunk {
    Inflated,
    Failed,
    LeftOutUnder(Limit),
}

pub struct ChunkInflater<'o> {
    object: Object<'o>,
    inflating: DeflateDecoder,
    chunk: Vec<u8>,
    output: Vec<u8>,
}

impl<'o> ChunkInflater<'o> {
    pub fn of(object: Object<'o>) -> Self {
        Self {
            inflating: DeflateDecoder::raw(object.work()),
            object,
            chunk: Vec::new(),
            output: Vec::new(),
        }
    }

    pub fn set_file(
        &mut self,
        data: ObjectWindow,
        production: &mut dyn Production,
        context: &mut ModuleContext,
    ) -> Result<SetFile, ModuleError> {
        let mut at = data.offset;
        let mut last_was_inflated = false;
        while at < data.end() {
            last_was_inflated = false;
            self.object
                .work()
                .charge_within_the_budget(UNITS_FOR_A_CHUNK)?;
            if data.end().saturating_sub(at) < LENGTH_BYTES {
                break;
            }
            let mut length = [0; 2];
            self.object.read_at(at, &mut length)?;
            at = at.saturating_add(LENGTH_BYTES);
            let length = u16::from_le_bytes(length);
            if length == 0 {
                continue;
            }
            if u64::from(length) > data.end().saturating_sub(at) {
                break;
            }
            self.chunk.resize(usize::from(length), 0);
            self.object.read_at(at, &mut self.chunk)?;
            at = at.saturating_add(u64::from(length));
            match self.chunk_inflated_into(production, context)? {
                Chunk::Inflated => last_was_inflated = true,
                Chunk::Failed => break,
                Chunk::LeftOutUnder(limit) => return Ok(SetFile::LeftOutUnder(limit)),
            }
        }
        Ok(if last_was_inflated {
            SetFile::Whole
        } else {
            SetFile::Failed
        })
    }

    fn chunk_inflated_into(
        &mut self,
        production: &mut dyn Production,
        context: &mut ModuleContext,
    ) -> Result<Chunk, ModuleError> {
        self.inflating.start_the_next_raw_stream();
        let mut left = self.chunk.as_slice();
        loop {
            self.output.clear();
            let inflated = self
                .inflating
                .decode(left, &mut self.output, OUTPUT_AT_ONCE);
            left = left.get(inflated.used..).unwrap_or_default();
            charge_inflated(&self.object, self.output.len())?;
            match inflated.stop {
                DeflateStop::Corrupt | DeflateStop::NeedsADictionary => return Ok(Chunk::Failed),
                DeflateStop::WorkSpent => return Err(InputError::WorkSpent.into()),
                DeflateStop::OutputFull | DeflateStop::InputShort | DeflateStop::StreamEnd => {}
            }
            let fresh = u64::try_from(self.output.len()).unwrap_or(u64::MAX);
            let written = production.length();
            let admitted = context.admit_a_declared_size(Some(written.saturating_add(fresh)));
            let room = match admitted {
                Ok(()) => fresh,
                Err(Limit::LargestFile | Limit::LargestScan) => context
                    .room_to_decode()
                    .unwrap_or(u64::MAX)
                    .saturating_sub(written)
                    .min(fresh),
                Err(limit) => return Ok(Chunk::LeftOutUnder(limit)),
            };
            let kept = usize::try_from(room).unwrap_or(usize::MAX);
            production.write(self.output.get(..kept).unwrap_or_default())?;
            if room < fresh || inflated.stop != DeflateStop::OutputFull {
                return Ok(Chunk::Inflated);
            }
        }
    }
}
