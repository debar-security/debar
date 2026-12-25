use std::collections::BTreeMap;
use std::rc::Rc;

use debar_platform::input::{InputError, ObjectBytes as _};

use crate::context::ModuleContext;
use crate::held_bytes::{BoundedMemory, GrowingRoom};
use crate::limits::Limit;
use crate::module::{ModuleError, PartBytes};
use crate::ole2::distributed_stream::{
    BYTES_BEFORE_THE_CIPHERED, DistributedStream, starts_as_a_distributed_stream,
};
use crate::ole2::findings::DocumentInformation;
use crate::ole2::hangul_document_information::ItemsNeverCompressed;
use crate::ole2::hangul_documents::{
    EntriesOfAHangulDocument, HangulHeader, StreamsBeginning, is_named_as_compressed,
    number_of_a_binary_item,
};
use crate::ole2::pending_outputs::PendingOutputs;
use crate::ole2::sectors::Sectors;
use crate::ole2::stream_bytes::{ChainedStream, ReadAlone, StreamChain, UnitsRead};
use crate::ole2::stream_decoding::{
    Compressed, CompressedAs, InflatedUpTo, NotWhole, child_owed, inflated_stream,
};
use crate::raw_deflate_stream::StopsAt;

const RAW_DEFLATE: CompressedAs = CompressedAs::RawDeflate(StopsAt::TheEndOfWhatWasRead);
const STREAM_HELD_BYTES: u64 = 128;

#[derive(Debug, Clone, Copy)]
struct HangulStream {
    inflated_by_the_reference: bool,
    named_as_compressed: bool,
    item: Option<u16>,
}

pub struct HangulStreamsLeftOut {
    entries: EntriesOfAHangulDocument,
    streams: BTreeMap<StreamChain, HangulStream>,
    held: GrowingRoom,
    items: Option<ItemsNeverCompressed>,
}

pub struct HangulDocument {
    pub header: Option<HangulHeader>,
    pub document_information: DocumentInformation,
}

impl HangulStreamsLeftOut {
    pub fn none_yet(memory: &BoundedMemory) -> Self {
        Self {
            entries: EntriesOfAHangulDocument::default(),
            streams: BTreeMap::new(),
            held: memory.growing_room(),
            items: None,
        }
    }

    pub fn note_an_entrys_name(&mut self, name: &str) {
        self.entries.note(name);
    }

    pub fn note(
        &mut self,
        sectors: &Sectors<'_>,
        chain: StreamChain,
        name: Option<&str>,
        inflated_by_the_reference: bool,
    ) -> Result<(), InputError> {
        if chain.declared_size == 0 {
            return Ok(());
        }
        let named_as_compressed = name.is_some_and(is_named_as_compressed);
        let item = name.and_then(number_of_a_binary_item);
        if let Some(noted) = self.streams.get_mut(&chain) {
            noted.inflated_by_the_reference |= inflated_by_the_reference;
            noted.named_as_compressed |= named_as_compressed;
            noted.item = noted.item.or(item);
            return Ok(());
        }
        sectors.charge_an_entry_kept()?;
        if !self.held.grown_by(STREAM_HELD_BYTES) {
            sectors.note_reading_refused();
            return Ok(());
        }
        self.streams.insert(
            chain,
            HangulStream {
                inflated_by_the_reference,
                named_as_compressed,
                item,
            },
        );
        Ok(())
    }

    pub const fn show_a_document(&self) -> bool {
        self.entries.show_a_document()
    }

    pub fn next<'o>(
        &mut self,
        document: &HangulDocument,
        sectors: &Rc<Sectors<'o>>,
        units_read: &mut UnitsRead,
        context: &mut ModuleContext,
        pending: &mut PendingOutputs<'o>,
    ) -> Result<bool, ModuleError> {
        let Some((chain, noted)) = self.streams.pop_first() else {
            return Ok(false);
        };
        let read = match ChainedStream::read_alone(
            sectors,
            chain,
            units_read,
            None,
            context.accounts(),
        )? {
            ReadAlone::Read(read) => read.stream,
            ReadAlone::SharesMoreThanMayBeReadAgain => {
                context.reached_silently(Limit::ExtraSize);
                return Ok(true);
            }
            ReadAlone::WithoutMemory => return Ok(true),
        };
        let says_compressed = document
            .header
            .is_some_and(|header| header.says_compressed() && !header.says_encrypted());
        let beginning = StreamsBeginning::of(&read)?;
        if starts_as_a_distributed_stream(&beginning) {
            let deciphered = DistributedStream::of(read, context.accounts(), context.work())?;
            let as_it_is = deciphered.read_apart();
            let deciphered_bytes = deciphered.length();
            let mut not_whole = |_: &mut ModuleContext| {
                Ok(if says_compressed {
                    NotWhole::Damaged
                } else {
                    NotWhole::NeverCompressed
                })
            };
            let compressed = Compressed {
                method: RAW_DEFLATE,
                begins_at: BYTES_BEFORE_THE_CIPHERED,
                not_whole: &mut not_whole,
            };
            let up_to = inflated_stream(Box::new(deciphered), compressed, context, pending)?;
            let left_from = match up_to {
                _ if !says_compressed => 0,
                Some(InflatedUpTo::TheEnd(up_to)) => {
                    up_to.saturating_sub(BYTES_BEFORE_THE_CIPHERED)
                }
                Some(InflatedUpTo::ByteTheReferenceStopsAt) | None => deciphered_bytes,
            };
            if left_from < deciphered_bytes
                && let Some(as_it_is) = as_it_is
            {
                let left = as_it_is.tail_from(left_from);
                pending.push_back(child_owed(PartBytes::Regenerable(Box::new(left)), context));
            }
            return Ok(true);
        }
        if noted.inflated_by_the_reference {
            return Ok(true);
        }
        let as_it_is = read.read_apart();
        let mut not_whole = |context: &mut ModuleContext| {
            let expected = says_compressed && noted.named_as_compressed;
            Ok(
                if expected
                    && !self
                        .is_never_compressed(noted.item, &beginning, document, sectors, context)?
                {
                    NotWhole::Damaged
                } else {
                    NotWhole::NeverCompressed
                },
            )
        };
        let compressed = Compressed::from_its_start(RAW_DEFLATE, &mut not_whole);
        let up_to = inflated_stream(Box::new(read), compressed, context, pending)?;
        if let Some(InflatedUpTo::TheEnd(up_to)) = up_to
            && let Some(as_it_is) = as_it_is
            && let Some(tail) = as_it_is.tail_from(up_to, context.accounts())?
        {
            pending.push_back(child_owed(PartBytes::Regenerable(Box::new(tail)), context));
        }
        Ok(true)
    }

    fn is_never_compressed(
        &mut self,
        item: Option<u16>,
        beginning: &StreamsBeginning,
        document: &HangulDocument,
        sectors: &Rc<Sectors<'_>>,
        context: &ModuleContext,
    ) -> Result<bool, ModuleError> {
        let Some(item) = item else {
            return Ok(false);
        };
        if beginning.is_that_of_a_file() {
            return Ok(true);
        }
        let items = match self.items.take() {
            Some(items) => Some(items),
            None => {
                ItemsNeverCompressed::listed_in(document.document_information, sectors, context)?
            }
        };
        Ok(items.is_none_or(|items| self.items.insert(items).list(item)))
    }
}
