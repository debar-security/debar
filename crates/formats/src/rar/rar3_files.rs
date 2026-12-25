use debar_platform::input::ObjectBytes;

use crate::context::ModuleContext;
use crate::decoder_history::DecoderMemory;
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
use crate::rar::headers::{EntryData, Rar4Compression, Rar4Method};
use crate::rar::rar_bits::PackedBits;
use crate::rar::rar_window::{RarWindow, window_bytes_for};
use crate::rar::rar3_decoder::{DECODER_HELD_BYTES, EntryEnd, Ppmd, Rar3Decoder};
use crate::rar::rar3_ppmd::PpmdModelHeld;
use crate::rar::rar3_releases::{EntryOutput, LastWrite};
use crate::rar::rar3_transforms::FILTER_MEMORY_BYTES;
use crate::rar::rar5_filters::Emit;

type ReadyToDecode<'o> = Result<(Object<'o>, Vec<Limit>), Vec<Limit>>;

struct Ending {
    end: Option<EntryEnd>,
    incomplete: bool,
    last_write: LastWrite,
    read: Reading,
}

impl Ending {
    const fn named_for_a_comment(&self) -> Option<Limit> {
        match self.end {
            None => Some(Limit::LargestDecoderHistory),
            Some(EntryEnd::ModelNotHeld(limit)) => Some(limit),
            Some(EntryEnd::Damaged | EntryEnd::FirstTablesFailed) => Some(Limit::DamagedStructure),
            Some(EntryEnd::Ended | EntryEnd::DataEnded) => None,
        }
    }

    const fn solid_chain_lost_to(&self) -> Option<Limit> {
        match self.end {
            Some(EntryEnd::ModelNotHeld(limit)) => Some(limit),
            Some(
                EntryEnd::Ended
                | EntryEnd::DataEnded
                | EntryEnd::Damaged
                | EntryEnd::FirstTablesFailed,
            )
            | None => None,
        }
    }

    const fn named_for_a_file(&self) -> Option<Limit> {
        match self.named_for_a_comment() {
            None if self.incomplete => Some(Limit::DamagedStructure),
            named => named,
        }
    }
}

const LONGEST_TAIL_AN_ENCODER_LEAVES: u64 = 16;

const fn read_with_the_tail(read: u64, packed_length: u64) -> u64 {
    if packed_length.saturating_sub(read) <= LONGEST_TAIL_AN_ENCODER_LEAVES {
        packed_length
    } else {
        read
    }
}

pub struct Rar3ArchiveDecoder {
    decoder: Option<Rar3Decoder>,
    ppmd: PpmdModelHeld,
    solid_chain_lost: Option<Limit>,
    an_entry_extracted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommentKept {
    EveryWrite,
    LastWrite,
}

impl Rar3ArchiveDecoder {
    pub const fn new() -> Self {
        Self {
            decoder: None,
            ppmd: PpmdModelHeld::Missing,
            solid_chain_lost: None,
            an_entry_extracted: false,
        }
    }

    pub const fn entry_extracted(&mut self) {
        self.an_entry_extracted = true;
    }

    pub const fn an_entry_was_extracted(&self) -> bool {
        self.an_entry_extracted
    }

    pub fn decoded(
        &mut self,
        archive: &Object<'_>,
        data: &EntryData,
        compression: Rar4Compression,
        wanted: Wanted,
        context: &mut ModuleContext,
    ) -> Result<Decoded, ModuleError> {
        let (packed, limits) =
            match self.packed_for_the_decoder(archive, data, compression, context)? {
                Ok(ready) => ready,
                Err(limits) => {
                    return Ok(Decoded::left_out_under(limits));
                }
            };
        let mut lost_to = None;
        let memory = context.decoder_memory();
        let decoded = produced(&packed, limits, wanted, context, |sink| {
            let ending = self.decoded_into(
                &packed,
                data,
                compression,
                sink,
                CommentKept::EveryWrite,
                &memory,
            )?;
            lost_to = ending.solid_chain_lost_to();
            Ok(DecodingDone {
                named: ending.named_for_a_file().filter(|_| !data.is_empty()),
                read: ending.read,
            })
        })?;
        self.solid_chain_lost = lost_to;
        Ok(decoded)
    }

    pub fn decoded_comment(
        &mut self,
        archive: &Object<'_>,
        data: &EntryData,
        compression: Rar4Compression,
        kept: CommentKept,
        wanted: CommentWanted,
        context: &mut ModuleContext,
    ) -> Result<DecodedComment, ModuleError> {
        let (packed, mut limits) =
            match self.packed_for_the_decoder(archive, data, compression, context)? {
                Ok(ready) => ready,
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
        let last_write_only = matches!(kept, CommentKept::LastWrite);
        let mut sink = |bytes: &[u8]| -> Result<(), ModuleError> {
            if let Some(check) = &mut check {
                check.take(bytes, &work)?;
            }
            if !last_write_only {
                text.take(bytes, &work)?;
            }
            extent.take(bytes);
            whole.take(bytes)
        };
        let memory = context.decoder_memory();
        let ending = self.decoded_into(&packed, data, compression, &mut sink, kept, &memory)?;
        limits.extend(if check.is_some() {
            ending.named_for_a_comment()
        } else {
            ending.named_for_a_file()
        });
        let dropped_by_the_reference = ending.last_write.empty && ending.last_write.bytes.is_some();
        let text = match ending.last_write.bytes {
            Some(last) => {
                let mut text = CommentTextOfAStream::new(wanted.characters);
                text.take(&last, &work)?;
                Some(text.text())
            }
            None => Some(text.text()),
        };
        Ok(DecodedComment {
            text,
            check_holds: check.is_none_or(CheckBeingMade::holds),
            limits,
            dropped_by_the_reference,
            extent,
            whole: whole.finished(),
            read: ending.read,
        })
    }

    fn packed_for_the_decoder<'o>(
        &mut self,
        archive: &Object<'o>,
        data: &EntryData,
        compression: Rar4Compression,
        context: &ModuleContext,
    ) -> Result<ReadyToDecode<'o>, ModuleError> {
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
            self.ppmd.lost_to(lost);
            limits.push(lost);
            return Ok(Err(limits));
        }
        if let Err(limit) = self.window_for(compression, &packed, context)? {
            self.solid_chain_lost = Some(limit);
            self.ppmd.lost_to(limit);
            limits.push(limit);
            return Ok(Err(limits));
        }
        self.solid_chain_lost = None;
        Ok(Ok((packed, limits)))
    }

    fn decoded_into(
        &mut self,
        packed: &Object<'_>,
        data: &EntryData,
        compression: Rar4Compression,
        sink: &mut Emit<'_>,
        kept: CommentKept,
        memory: &DecoderMemory,
    ) -> Result<Ending, ModuleError> {
        let Some(decoder) = self.decoder.as_mut() else {
            return Ok(Ending {
                end: None,
                incomplete: false,
                last_write: LastWrite {
                    bytes: None,
                    empty: false,
                },
                read: Reading::default(),
            });
        };
        let output = EntryOutput::new(DeclaredSize::of(data), sink);
        let mut output = match kept {
            CommentKept::EveryWrite => output,
            CommentKept::LastWrite => output.keeping_the_last_write(),
        };
        let mut bits = PackedBits::new(packed.clone());
        let end = match compression.method {
            Rar4Method::Rar15 => {
                decoder.rar15_entry(&mut bits, packed, compression.solid, &mut output)?
            }
            Rar4Method::Rar20 => {
                decoder.rar20_entry(&mut bits, packed, compression.solid, &mut output)?
            }
            Rar4Method::Rar29 => {
                let mut ppmd = Ppmd {
                    model: &mut self.ppmd,
                    memory,
                };
                decoder.entry(&mut bits, packed, compression.solid, &mut output, &mut ppmd)?
            }
        };
        let incomplete = output.short_of_the_declared_size()
            || output.bytes_left_out()
            || decoder.bytes_held_back();
        decoder.entry_ended();
        Ok(Ending {
            end: Some(end),
            incomplete,
            read: Reading {
                packed_bytes: read_with_the_tail(bits.bytes_consumed(), packed.length()),
                more_than_declared: output.held_more_than_declared(),
            },
            last_write: output.last_write(),
        })
    }

    fn window_for(
        &mut self,
        compression: Rar4Compression,
        packed: &Object<'_>,
        context: &ModuleContext,
    ) -> Result<Result<(), Limit>, ModuleError> {
        let wanted = window_bytes_for(compression.dictionary, compression.decoded_by);
        let held = self
            .decoder
            .as_ref()
            .map_or(0, |decoder| decoder.window().size());
        if wanted <= held {
            return Ok(Ok(()));
        }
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
        let filter_memory = match context.history(FILTER_MEMORY_BYTES) {
            Ok(memory) => memory,
            Err(limit) => return Ok(Err(limit)),
        };
        let Some(state_charged) = context
            .regenerated_reading()
            .room_for(u64::try_from(DECODER_HELD_BYTES).unwrap_or(u64::MAX))
        else {
            return Ok(Err(Limit::RegeneratedReadingMemory));
        };
        self.decoder = Some(Rar3Decoder::new(
            larger,
            filter_memory,
            state_charged,
            packed,
        )?);
        Ok(Ok(()))
    }
}
