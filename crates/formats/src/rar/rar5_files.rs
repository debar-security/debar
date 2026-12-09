use std::rc::Rc;

use debar_image::FoundBy;
use debar_matching::ByteWork;
use debar_platform::input::ObjectBytes;

use crate::context::ModuleContext;
use crate::limits::Limit;
use crate::module::ModuleError;
use crate::object::Object;
use crate::rar::headers::{EntryData, Rar5Compression};
use crate::rar::rar5_decoder::{EntryEnd, Rar5Decoder};
use crate::rar::rar5_output::{DeclaredSize, EntryOutput};
use crate::rar::rar5_window::{Rar5Window, window_bytes_for};

pub struct ArchiveDecoder {
    decoder: Option<Rar5Decoder>,
    solid_chain_lost: bool,
}

pub struct Decoded {
    pub bytes: Option<Rc<dyn ObjectBytes>>,
    pub crc: Option<u32>,
    pub limits: Vec<Limit>,
}

impl ArchiveDecoder {
    pub const fn new() -> Self {
        Self {
            decoder: None,
            solid_chain_lost: false,
        }
    }

    pub fn decoded(
        &mut self,
        archive: &Object<'_>,
        data: &EntryData,
        compression: Rar5Compression,
        (most_kept, digested): (Option<u64>, bool),
        found_by: FoundBy,
        context: &mut ModuleContext,
    ) -> Result<Decoded, ModuleError> {
        let mut limits = Vec::new();
        let packed_size = not_negative(data.packed_size);
        let present = archive.length().saturating_sub(data.at).min(packed_size);
        if present < packed_size {
            limits.push(Limit::DamagedStructure);
        }
        let packed = archive
            .window(data.at, present)
            .unwrap_or_else(|| Object::held(Vec::new(), archive.work()));
        if compression.solid && self.solid_chain_lost {
            limits.push(Limit::LargestDecoderHistory);
            return Ok(nothing(limits));
        }
        if let Err(limit) = self.window_for(compression, &packed, context)? {
            self.solid_chain_lost = true;
            limits.push(limit);
            return Ok(nothing(limits));
        }
        self.solid_chain_lost = false;
        let Some(stream) = self.decoder.as_mut() else {
            limits.push(Limit::LargestDecoderHistory);
            return Ok(nothing(limits));
        };
        let room = most_kept.unwrap_or(u64::MAX);
        let mut production = match found_by {
            FoundBy::TheReference => context.produce()?,
            FoundBy::DebarAlone => context.produce_beyond_the_reference()?,
        };
        let mut crc = flate2::Crc::new();
        let mut produced = 0u64;
        let work = packed.work();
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
            if !kept.is_empty() {
                production.write(kept)?;
            }
            Ok(())
        };
        let mut output = EntryOutput::new(declared_of(data), packed.work(), &mut sink);
        let end = stream.entry(&packed, compression.solid, &mut output);
        let finished = production.finished();
        if end? != EntryEnd::Whole {
            limits.push(Limit::DamagedStructure);
        }
        if produced > room {
            limits.push(cut_by(context));
        }
        let bytes = (finished.length() > 0).then_some(finished);
        Ok(Decoded {
            bytes,
            crc: digested.then(|| crc.sum()),
            limits,
        })
    }

    fn window_for(
        &mut self,
        compression: Rar5Compression,
        packed: &Object<'_>,
        context: &ModuleContext,
    ) -> Result<Result<(), Limit>, ModuleError> {
        let wanted = window_bytes_for(compression.dictionary);
        let held = self
            .decoder
            .as_ref()
            .map_or(0, |decoder| decoder.window().size());
        if wanted > held {
            if !compression.solid {
                self.decoder = None;
            }
            let Ok(length) = usize::try_from(wanted) else {
                return Ok(Err(Limit::LargestDecoderHistory));
            };
            let history = match context.history(length) {
                Ok(history) => history,
                Err(limit) => {
                    self.decoder = None;
                    return Ok(Err(limit));
                }
            };
            let larger = Rar5Window::of(history);
            match self.decoder.as_mut() {
                Some(decoder) => decoder.grow_the_window(larger, packed)?,
                None => self.decoder = Some(Rar5Decoder::new(larger, packed)?),
            }
        }
        Ok(Ok(()))
    }
}

fn declared_of(data: &EntryData) -> DeclaredSize {
    match data.declared_size {
        None => DeclaredSize::Unknown,
        Some(size) if i64::try_from(size).is_err() => DeclaredSize::ReadAsNegative,
        Some(size) => DeclaredSize::Stated(size),
    }
}

fn not_negative(size: u64) -> u64 {
    if i64::try_from(size).is_ok() { size } else { 0 }
}

fn nothing(limits: Vec<Limit>) -> Decoded {
    Decoded {
        bytes: None,
        crc: None,
        limits,
    }
}

fn cut_by(context: &ModuleContext) -> Limit {
    match (context.largest_file(), context.scan_bytes_left()) {
        (Some(largest), Some(left)) if left < largest => Limit::LargestScan,
        (None, Some(_)) => Limit::LargestScan,
        _ => Limit::LargestFile,
    }
}
