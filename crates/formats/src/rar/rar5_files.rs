use debar_image::FoundBy;
use debar_matching::ByteWork;
use debar_platform::input::ObjectBytes;

use crate::byte_store::DiscardedOutput;
use crate::context::ModuleContext;
use crate::limits::Limit;
use crate::module::ModuleError;
use crate::object::Object;
use crate::rar::comment_text::CommentTextOfAStream;
use crate::rar::declared_size::DeclaredSize;
use crate::rar::entry_production::{Decoded, DecodedComment, not_negative, produced};
use crate::rar::headers::{EntryData, Rar5Compression};
use crate::rar::rar_window::{RarWindow, window_bytes_for};
use crate::rar::rar5_decoder::{EntryEnd, Rar5Decoder};
use crate::rar::rar5_filters::Emit;
use crate::rar::rar5_output::EntryOutput;

pub struct ArchiveDecoder {
    decoder: Option<Rar5Decoder>,
    solid_chain_lost: bool,
    decoded_by: FoundBy,
}

struct Packed<'o> {
    packed: Object<'o>,
    limits: Vec<Limit>,
}

impl ArchiveDecoder {
    pub const fn new(decoded_by: FoundBy) -> Self {
        Self {
            decoder: None,
            solid_chain_lost: false,
            decoded_by,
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
        let (packed, limits) =
            match self.packed_for_the_decoder(archive, data, compression, context)? {
                Ok(Packed { packed, limits }) => (packed, limits),
                Err(limits) => {
                    return Ok(Decoded {
                        bytes: None,
                        limits,
                        digest: None,
                        larger_than_its_room: None,
                    });
                }
            };
        produced(&packed, limits, most_kept, found_by, context, |sink| {
            Ok((!self.decoded_into(&packed, data, compression, sink)?)
                .then_some(Limit::DamagedStructure))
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
                        dropped_by_the_reference: false,
                    });
                }
            };
        let mut crc = flate2::Crc::new();
        let mut text = CommentTextOfAStream::new();
        let work = packed.work();
        let dropped = DiscardedOutput::charging(packed.work());
        let mut sink = |bytes: &[u8]| -> Result<(), ModuleError> {
            dropped.discard(u64::try_from(bytes.len()).unwrap_or(u64::MAX))?;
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
            dropped_by_the_reference: false,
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
        let mut output = EntryOutput::new(DeclaredSize::of(data), packed.work(), sink);
        Ok(stream.entry(
            packed,
            compression.solid,
            compression.distances,
            &mut output,
        )? == EntryEnd::Whole)
    }

    fn window_for(
        &mut self,
        compression: Rar5Compression,
        packed: &Object<'_>,
        context: &ModuleContext,
    ) -> Result<Result<(), Limit>, ModuleError> {
        let wanted = window_bytes_for(compression.dictionary, self.decoded_by);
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
            let larger = RarWindow::of(history);
            match self.decoder.as_mut() {
                Some(decoder) => decoder.grow_the_window(larger, packed)?,
                None => self.decoder = Some(Rar5Decoder::new(larger)),
            }
        }
        Ok(Ok(()))
    }
}
