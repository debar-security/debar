use debar_platform::input::{InputError, ObjectBytes};

use crate::alz::decoded_output::{DecodedOutput, Room, next_piece};
use crate::alz::member_decoding::{Reading, StreamEnd, StreamRead};
use crate::decoded_byte_work::DecodedBy;
use crate::deflate_decoder::{DeflateDecoder, DeflateStop};
use crate::module::ModuleError;
use crate::object::Object;

const RING_BYTES: usize = 32 * 1024;
const OUTPUT_OF_A_CALL: usize = 8192;

pub fn decoded(
    packed: &Object<'_>,
    reading: Reading,
    output: &mut DecodedOutput,
) -> Result<StreamRead, ModuleError> {
    let mut decoder = DeflateDecoder::lenient(packed.work());
    let mut piece = Vec::new();
    let mut piece_ends_at = 0u64;
    let mut used = 0usize;
    let mut steps = RingSteps::default();
    let end = loop {
        let from = steps.bytes.len();
        let room = RING_BYTES.saturating_sub(steps.in_the_ring);
        let step = decoder.decode(
            piece.get(used..).unwrap_or_default(),
            &mut steps.bytes,
            room,
        );
        used = used.saturating_add(step.used);
        let made = steps.bytes.len().saturating_sub(from);
        DecodedBy::Inflating.charge(packed, steps.bytes.get(from..).unwrap_or_default())?;
        steps.in_the_ring = steps.in_the_ring.saturating_add(made) % RING_BYTES;
        let (kept, end) = match step.stop {
            DeflateStop::OutputFull => (steps.kept_at_the_end_of_the_ring(), None),
            DeflateStop::InputShort => {
                let end = (piece_ends_at >= packed.length()).then_some(StreamEnd::Broken);
                (steps.bytes.len(), end)
            }
            DeflateStop::StreamEnd => (steps.bytes.len(), Some(StreamEnd::Whole)),
            DeflateStop::Corrupt | DeflateStop::NeedsADictionary => {
                let kept = match reading {
                    Reading::AsTheReferenceReads => 0,
                    Reading::AsTheFormatStates => steps.bytes.len(),
                };
                (kept, Some(StreamEnd::Broken))
            }
            DeflateStop::WorkSpent => return Err(InputError::WorkSpent.into()),
        };
        if output.take(packed, steps.bytes.get(..kept).unwrap_or_default())? == Room::IsUsedUp {
            break StreamEnd::BeyondTheRoom;
        }
        steps.bytes.drain(..kept);
        if let Some(end) = end {
            break end;
        }
        if step.stop == DeflateStop::InputShort {
            next_piece(packed, piece_ends_at, &mut piece)?;
            piece_ends_at = piece_ends_at.saturating_add(piece.as_slice().length());
            used = 0;
        }
    };
    let unused = piece.len().saturating_sub(used);
    Ok(StreamRead {
        read: piece_ends_at.saturating_sub(u64::try_from(unused).unwrap_or(0)),
        end,
    })
}

#[derive(Default)]
struct RingSteps {
    bytes: Vec<u8>,
    in_the_ring: usize,
}

impl RingSteps {
    fn kept_at_the_end_of_the_ring(&self) -> usize {
        if self.bytes.len() < OUTPUT_OF_A_CALL {
            0
        } else {
            self.bytes.len()
        }
    }
}
