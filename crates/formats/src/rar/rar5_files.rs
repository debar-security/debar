use debar_image::FoundBy;
use debar_platform::input::ObjectBytes;

use crate::context::ModuleContext;
use crate::limits::Limit;
use crate::module::ModuleError;
use crate::object::Object;
use crate::rar::comment_text::{CommentTextOfAStream, ContentExtent};
use crate::rar::content_check::CheckBeingMade;
use crate::rar::declared_size::DeclaredSize;
use crate::rar::entry_production::{
    CommentWanted, Decoded, DecodedComment, DecodingDone, Reading, Wanted, WholeCommentBeingKept,
    not_negative, produced,
};
use crate::rar::headers::{EntryData, Rar5Compression};
use crate::rar::rar_window::{RarWindow, window_bytes_for};
use crate::rar::rar5_decoder::{DECODER_HELD_BYTES, EntryEnd, Rar5Decoder};
use crate::rar::rar5_filters::Emit;
use crate::rar::rar5_output::EntryOutput;

pub struct ArchiveDecoder {
    decoder: Option<Rar5Decoder>,
    solid_chain_lost: Option<Limit>,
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
            solid_chain_lost: None,
            decoded_by,
        }
    }

    pub fn decoded(
        &mut self,
        archive: &Object<'_>,
        data: &EntryData,
        compression: Rar5Compression,
        wanted: Wanted,
        context: &mut ModuleContext,
    ) -> Result<Decoded, ModuleError> {
        let (packed, limits) =
            match self.packed_for_the_decoder(archive, data, compression, context)? {
                Ok(Packed { packed, limits }) => (packed, limits),
                Err(limits) => {
                    return Ok(Decoded::left_out_under(limits));
                }
            };
        produced(&packed, limits, wanted, context, |sink| {
            let (end, read) = self.decoded_into(&packed, data, compression, sink)?;
            Ok(DecodingDone {
                named: (end != EntryEnd::Whole && !data.is_empty())
                    .then_some(Limit::DamagedStructure),
                read,
            })
        })
    }

    pub fn decoded_comment(
        &mut self,
        archive: &Object<'_>,
        data: &EntryData,
        compression: Rar5Compression,
        wanted: CommentWanted,
        context: &mut ModuleContext,
    ) -> Result<DecodedComment, ModuleError> {
        let (packed, mut limits) =
            match self.packed_for_the_decoder(archive, data, compression, context)? {
                Ok(Packed { packed, limits }) => (packed, limits),
                Err(limits) => {
                    return Ok(DecodedComment::left_out_under(limits));
                }
            };
        let mut text = CommentTextOfAStream::new(wanted.characters);
        let mut extent = ContentExtent::new();
        let mut whole = WholeCommentBeingKept::started(context)?;
        let work = packed.work();
        let mut check = wanted
            .listed_check
            .map(|listed| CheckBeingMade::against(listed, &work))
            .transpose()?;
        let mut sink = |bytes: &[u8]| -> Result<(), ModuleError> {
            if let Some(check) = &mut check {
                check.take(bytes, &work)?;
            }
            text.take(bytes, &work)?;
            extent.take(bytes);
            whole.take(bytes)
        };
        let (end, read) = self.decoded_into(&packed, data, compression, &mut sink)?;
        if end != EntryEnd::Whole {
            limits.push(Limit::DamagedStructure);
        }
        Ok(DecodedComment {
            text: Some(text.text()),
            check_holds: check.is_none_or(CheckBeingMade::holds),
            limits,
            dropped_by_the_reference: false,
            extent,
            whole: whole.finished(),
            read,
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
        if let (true, Some(lost)) = (compression.solid, self.solid_chain_lost) {
            limits.push(lost);
            return Ok(Err(limits));
        }
        if let Err(limit) = self.window_for(compression, &packed, context)? {
            self.solid_chain_lost = Some(limit);
            limits.push(limit);
            return Ok(Err(limits));
        }
        self.solid_chain_lost = None;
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
    ) -> Result<(EntryEnd, Reading), ModuleError> {
        let Some(stream) = self.decoder.as_mut() else {
            return Ok((EntryEnd::Damaged, Reading::default()));
        };
        let mut output = EntryOutput::new(DeclaredSize::of(data), packed.work(), sink);
        let end = stream.entry(
            packed,
            compression.solid,
            compression.distances,
            &mut output,
        )?;
        let read = Reading {
            packed_bytes: packed.length(),
            more_than_declared: output.held_more_than_declared(),
        };
        Ok((end, read))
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
            if let Some(decoder) = self.decoder.as_mut() {
                decoder.grow_the_window(larger, packed)?;
                return Ok(Ok(()));
            }
            let Some(state_charged) = context.regenerated_reading().room_for(DECODER_HELD_BYTES)
            else {
                return Ok(Err(Limit::RegeneratedReadingMemory));
            };
            self.decoder = Some(Rar5Decoder::new(larger, state_charged));
        }
        Ok(Ok(()))
    }
}
