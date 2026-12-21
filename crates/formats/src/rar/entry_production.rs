use std::rc::Rc;

use debar_image::FoundBy;
use debar_matching::ByteWork;
use debar_platform::input::ObjectBytes;

use crate::byte_store::{DiscardedOutput, StoreError};
use crate::context::ModuleContext;
use crate::limits::Limit;
use crate::module::ModuleError;
use crate::object::Object;
use crate::rar::extraction_proof::proof_is_wanted;
use crate::rar::rar5_filters::Emit;

pub struct Decoded {
    pub bytes: Option<Rc<dyn ObjectBytes>>,
    pub limits: Vec<Limit>,
    pub digest: Option<Digest>,
    pub larger_than_its_room: Option<u64>,
}

pub struct DecodedComment {
    pub text: Option<Vec<u8>>,
    pub crc: Option<u32>,
    pub limits: Vec<Limit>,
    pub dropped_by_the_reference: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Digest {
    pub produced: u64,
    pub crc: u32,
}

pub fn produced(
    packed: &Object<'_>,
    mut limits: Vec<Limit>,
    most_kept: Option<u64>,
    found_by: FoundBy,
    context: &mut ModuleContext,
    decode: impl FnOnce(&mut Emit<'_>) -> Result<Option<Limit>, ModuleError>,
) -> Result<Decoded, ModuleError> {
    let digested = proof_is_wanted(found_by, context);
    let room = most_kept.unwrap_or(u64::MAX);
    let mut production = match found_by {
        FoundBy::TheReference => context.produce()?,
        FoundBy::DebarAlone => context.produce_beyond_the_reference()?,
    };
    let mut produced = 0u64;
    let mut refused_by_the_store = None;
    let mut crc = flate2::Crc::new();
    let work = packed.work();
    let dropped = DiscardedOutput::charging(packed.work());
    let mut sink = |bytes: &[u8]| -> Result<(), ModuleError> {
        if digested {
            work.charge_bytes_within_the_budget(
                ByteWork::Digested,
                u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            )?;
            crc.update(bytes);
        }
        let kept = room.saturating_sub(produced);
        produced = produced.saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        let kept = bytes
            .get(..usize::try_from(kept).unwrap_or(usize::MAX).min(bytes.len()))
            .unwrap_or_default();
        let mut written = 0;
        if refused_by_the_store.is_none() && !kept.is_empty() {
            match production.write(kept) {
                Err(StoreError::Refused(limit)) => refused_by_the_store = Some(limit),
                outcome => {
                    outcome?;
                    written = kept.len();
                }
            }
        }
        dropped.discard(u64::try_from(bytes.len().saturating_sub(written)).unwrap_or(u64::MAX))?;
        Ok(())
    };
    let named = decode(&mut sink);
    let finished = production.finished();
    if let Some(limit) = refused_by_the_store {
        match found_by {
            FoundBy::TheReference => context.reached(limit),
            FoundBy::DebarAlone => context.reached_beyond_the_reference(limit),
        }
    }
    if let Some(limit) = named? {
        limits.push(limit);
    }
    let larger_than_its_room = (produced > room).then_some(produced);
    let bytes =
        (finished.length() > 0 && refused_by_the_store.is_none() && larger_than_its_room.is_none())
            .then_some(finished);
    let digest = digested.then(|| Digest {
        produced,
        crc: crc.sum(),
    });
    Ok(Decoded {
        bytes,
        limits,
        digest,
        larger_than_its_room,
    })
}

pub fn larger_than_the_room(context: &ModuleContext) -> Limit {
    match (context.largest_file(), context.scan_bytes_left()) {
        (Some(largest), Some(left)) if left < largest => Limit::LargestScan,
        (None, Some(_)) => Limit::LargestScan,
        _ => Limit::LargestFile,
    }
}

pub fn not_negative(size: u64) -> u64 {
    if i64::try_from(size).is_ok() { size } else { 0 }
}
