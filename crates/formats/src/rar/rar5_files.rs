use std::rc::Rc;

use debar_image::FoundBy;
use debar_matching::ByteWork;
use debar_platform::input::ObjectBytes;

use crate::byte_store::StoreError;
use crate::context::ModuleContext;
use crate::limits::Limit;
use crate::module::ModuleError;
use crate::object::Object;
use crate::rar::comment_text::CommentTextOfAStream;
use crate::rar::extraction_proof::proof_is_wanted;
use crate::rar::headers::{EntryData, Rar5Compression};
use crate::rar::rar5_decoder::{EntryEnd, Rar5Decoder};
use crate::rar::rar5_filters::Emit;
use crate::rar::rar5_output::{DeclaredSize, EntryOutput};
use crate::rar::rar5_window::{Rar5Window, window_bytes_for};

pub struct ArchiveDecoder {
    decoder: Option<Rar5Decoder>,
    solid_chain_lost: bool,
}

pub struct Decoded {
    pub bytes: Option<Rc<dyn ObjectBytes>>,
    pub limits: Vec<Limit>,
    pub digest: Option<Digest>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Digest {
    pub produced: u64,
    pub crc: u32,
}

struct Packed<'o> {
    packed: Object<'o>,
    limits: Vec<Limit>,
}

pub struct DecodedComment {
    pub text: Option<Vec<u8>>,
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
        most_kept: Option<u64>,
        found_by: FoundBy,
        context: &mut ModuleContext,
    ) -> Result<Decoded, ModuleError> {
        let digested = proof_is_wanted(found_by, context);
        let (packed, mut limits) =
            match self.packed_for_the_decoder(archive, data, compression, context)? {
                Ok(Packed { packed, limits }) => (packed, limits),
                Err(limits) => {
                    return Ok(Decoded {
                        bytes: None,
                        limits,
                        digest: None,
                    });
                }
            };
        let room = most_kept.unwrap_or(u64::MAX);
        let mut production = match found_by {
            FoundBy::TheReference => context.produce()?,
            FoundBy::DebarAlone => context.produce_beyond_the_reference()?,
        };
        let mut produced = 0u64;
        let mut refused_by_the_store = None;
        let mut crc = flate2::Crc::new();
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
            if refused_by_the_store.is_none() && !kept.is_empty() {
                match production.write(kept) {
                    Err(StoreError::Refused(limit)) => refused_by_the_store = Some(limit),
                    written => written?,
                }
            }
            Ok(())
        };
        let whole = self.decoded_into(&packed, data, compression, &mut sink);
        let finished = production.finished();
        if let Some(limit) = refused_by_the_store {
            match found_by {
                FoundBy::TheReference => context.reached(limit),
                FoundBy::DebarAlone => context.reached_beyond_the_reference(limit),
            }
        }
        if !whole? {
            limits.push(Limit::DamagedStructure);
        }
        if produced > room {
            limits.push(cut_by(context));
        }
        let bytes = (finished.length() > 0 && refused_by_the_store.is_none()).then_some(finished);
        let digest = digested.then(|| Digest {
            produced,
            crc: crc.sum(),
        });
        Ok(Decoded {
            bytes,
            limits,
            digest,
        })
    }

    pub fn decoded_comment(
        &mut self,
        archive: &Object<'_>,
        data: &EntryData,
        compression: Rar5Compression,
        digested: bool,
        context: &mut ModuleContext,
    ) -> Result<DecodedComment, ModuleError> {
        let (packed, mut limits) =
            match self.packed_for_the_decoder(archive, data, compression, context)? {
                Ok(Packed { packed, limits }) => (packed, limits),
                Err(limits) => {
                    return Ok(DecodedComment {
                        text: None,
                        crc: None,
                        limits,
                    });
                }
            };
        let mut crc = flate2::Crc::new();
        let mut text = CommentTextOfAStream::new();
        let work = packed.work();
        let mut sink = |bytes: &[u8]| -> Result<(), ModuleError> {
            if digested {
                work.charge_bytes_within_the_budget(
                    ByteWork::Digested,
                    u64::try_from(bytes.len()).unwrap_or(u64::MAX),
                )?;
                crc.update(bytes);
            }
            text.take(bytes);
            Ok(())
        };
        if !self.decoded_into(&packed, data, compression, &mut sink)? {
            limits.push(Limit::DamagedStructure);
        }
        Ok(DecodedComment {
            text: Some(text.text()),
            crc: digested.then(|| crc.sum()),
            limits,
        })
    }

    fn packed_for_the_decoder<'o>(
        &mut self,
        archive: &Object<'o>,
        data: &EntryData,
        compression: Rar5Compression,
        context: &ModuleContext,
    ) -> Result<Result<Packed<'o>, Vec<Limit>>, ModuleError> {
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
            return Ok(Err(limits));
        }
        if let Err(limit) = self.window_for(compression, &packed, context)? {
            self.solid_chain_lost = true;
            limits.push(limit);
            return Ok(Err(limits));
        }
        self.solid_chain_lost = false;
        if self.decoder.is_none() {
            limits.push(Limit::LargestDecoderHistory);
            return Ok(Err(limits));
        }
        Ok(Ok(Packed { packed, limits }))
    }

    fn decoded_into(
        &mut self,
        packed: &Object<'_>,
        data: &EntryData,
        compression: Rar5Compression,
        sink: &mut Emit<'_>,
    ) -> Result<bool, ModuleError> {
        let Some(stream) = self.decoder.as_mut() else {
            return Ok(false);
        };
        let mut output = EntryOutput::new(declared_of(data), packed.work(), sink);
        Ok(stream.entry(packed, compression.solid, &mut output)? == EntryEnd::Whole)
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

fn cut_by(context: &ModuleContext) -> Limit {
    match (context.largest_file(), context.scan_bytes_left()) {
        (Some(largest), Some(left)) if left < largest => Limit::LargestScan,
        (None, Some(_)) => Limit::LargestScan,
        _ => Limit::LargestFile,
    }
}
