use debar_image::FoundBy;
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

use crate::context::{ModuleContext, PartOutcome};
use crate::facts::{DocumentAction, EncryptedContent, Fact, LeftByASwitch, ScriptLanguage};
use crate::limits::Limit;
use crate::module::{ModuleError, ModuleOutput, Part, PartBytes, PartRole, PartSource};
use crate::object::Object;
use crate::pdf::copy_to_decipher::CopyToDecipher;
use crate::pdf::cross_reference::CrossReferences;
use crate::pdf::document::{DocumentBytes, RoomForPages};
use crate::pdf::encryption::ends_with_an_encrypt_key;
use crate::pdf::extraction::{
    CryptFiltersOfAStream, Extracted, Extraction, PageText, PageTextBytes, Wanted, page_text_bytes,
};
use crate::pdf::names::DocumentSigns;
use crate::pdf::object_dictionary::read_objects;
use crate::pdf::object_streams::ObjectStreams;
use crate::pdf::objects::{Home, LeftAtTheCount, Mark, ObjectTable, find_objects};
use crate::pdf::past_the_count::{Before, PastTheCount, ReadingPastTheCount};
use crate::pdf::reading_by_crypt_filters::PDF_DOCUMENTS_BY_THEIR_CRYPT_FILTERS;
use crate::pdf::reading_by_the_format::{
    ReadByTheReference, ReadingByTheFormat, Until, is_read_by_the_format_too,
};
use crate::pdf::searchable::Searchable;
use crate::pdf::security_handler::{OpenedEncryption, StatedEncryption};

const HEADER: &[u8] = b"%PDF-";
const HEADER_SEARCHED_WITHIN: u64 = 1032;
const SHORTEST_VERSION_MARK: u64 = 8;

pub enum DocumentParts<'o> {
    Unopened(Object<'o>),
    Open(Box<OpenDocument<'o>>),
    Finished(Vec<ModuleOutput<'o>>),
    EndedToBeReadAgain {
        left: Vec<ModuleOutput<'o>>,
        open: Box<OpenDocument<'o>>,
    },
    ReadAgain(Box<OpenDocument<'o>>),
}

pub struct Opened<'o> {
    pub document: DocumentBytes<'o>,
    pub header: u64,
    pub table: ObjectTable,
    left_at_the_count: Option<LeftAtTheCount>,
    pub streams: ObjectStreams<'o>,
    pub signs: DocumentSigns,
    pub encrypted: bool,
    pub stated_encryption: StatedEncryption,
    pub key: Option<OpenedEncryption>,
}

pub struct OpenDocument<'o> {
    document: DocumentBytes<'o>,
    header: u64,
    table: ObjectTable,
    left_at_the_count: Option<LeftAtTheCount>,
    past_the_count: Option<Box<PastTheCount<'o>>>,
    streams: ObjectStreams<'o>,
    signs: DocumentSigns,
    encrypted: bool,
    opened_encryption: Option<OpenedEncryption>,
    next: usize,
    waiting: Waiting<'o>,
    refused_walk_state_named: bool,
    read_by_the_reference: Option<ReadByTheReference>,
    by_the_format: ReadingByTheFormat<'o>,
    read_by_the_format_until: Option<Until>,
    lzw_streams_left_encoded: bool,
}

enum Waiting<'o> {
    Nothing,
    ForTheObject(PageText<'o>),
    ForThePageText,
}

impl<'o> PartSource<'o> for DocumentParts<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        loop {
            match std::mem::replace(self, Self::Finished(Vec::new())) {
                Self::Unopened(object) => {
                    let encryption_wanted = context.records_wanted() || context.facts_wanted();
                    if let Some(mut open) = open(&object, encryption_wanted, context)? {
                        open.lzw_streams_left_encoded = open
                            .table
                            .lzw_streams_follow(context.content_switches().lzw_streams);
                        if open.may_be_opened_otherwise() {
                            context.reached_silently(Limit::DamagedStructure);
                        }
                        let still_encrypted = open.still_encrypted();
                        *self = Self::Open(Box::new(open));
                        if still_encrypted {
                            return Ok(Some(is_still_encrypted()));
                        }
                    }
                }
                Self::Open(mut open) => {
                    let output = open.next_output(context)?;
                    match output {
                        Next::Output(output) => {
                            *self = Self::Open(open);
                            return Ok(Some(output));
                        }
                        Next::Stopped => return Ok(None),
                        Next::Ended => {
                            let left = open.ending(context);
                            *self = if open.is_read_again_by_its_crypt_filters() {
                                Self::EndedToBeReadAgain { left, open }
                            } else {
                                Self::Finished(left)
                            };
                        }
                    }
                }
                Self::EndedToBeReadAgain { mut left, open } => {
                    if let Some(output) = left.pop() {
                        *self = Self::EndedToBeReadAgain { left, open };
                        return Ok(Some(output));
                    }
                    *self = Self::ReadAgain(open);
                    return Ok(Some(ModuleOutput::ReadAgainAfterAllElse(
                        &PDF_DOCUMENTS_BY_THEIR_CRYPT_FILTERS,
                    )));
                }
                Self::ReadAgain(_) => return Ok(None),
                Self::Finished(mut left) => {
                    let output = left.pop();
                    *self = Self::Finished(left);
                    return Ok(output);
                }
            }
        }
    }

    fn copy_to_read_again(
        &mut self,
        most_bytes: u64,
        work: WorkMeter,
    ) -> Result<Option<Vec<u8>>, InputError> {
        match self {
            Self::ReadAgain(open) => open.copy_to_decipher(most_bytes, work),
            _ => Ok(None),
        }
    }
}

enum Next<'o> {
    Output(ModuleOutput<'o>),
    Stopped,
    Ended,
}

pub fn opened<'o>(
    object: &Object<'o>,
    encryption_wanted: bool,
    context: &mut ModuleContext,
) -> Result<Option<Opened<'o>>, ModuleError> {
    let searched = object.length().min(HEADER_SEARCHED_WITHIN);
    let mut first = vec![0u8; usize::try_from(searched).unwrap_or(0)];
    object.read_at(0, &mut first)?;
    let Some(header) = first.as_slice().find(HEADER, 0, searched) else {
        return Ok(None);
    };
    if searched.saturating_sub(header) < SHORTEST_VERSION_MARK {
        return Ok(None);
    }
    let Some(from_the_header) = object.onward_from(header) else {
        return Ok(None);
    };
    let Some(room_for_pages) = RoomForPages::of(&from_the_header, context) else {
        return Ok(None);
    };
    let walk_memory = &context.regenerated_reading().clone();
    let mut document = DocumentBytes::new(from_the_header);
    document.keep_its_pages_in(room_for_pages);
    document.keep_an_inflater_within(walk_memory);
    if encryption_wanted {
        document.watch_for_an_encrypt_key();
    }
    let mut table = ObjectTable::within(walk_memory);
    let mut signs = DocumentSigns::default();
    let left_at_the_count = find_objects(&document, 0, &mut table);
    let mut stated_encryption = StatedEncryption::at_the_end_of(&document);
    read_objects(&document, &mut table, &mut signs, &mut |hint_table| {
        stated_encryption.replace_by_the_trailer_before(hint_table, &document);
    });
    let encrypted = encryption_wanted && {
        let in_the_trailer_window = ends_with_an_encrypt_key(&document);
        in_the_trailer_window || document.encrypt_key_seen()
    };
    document.stop_watching_for_an_encrypt_key();
    let mut opened_encryption = stated_encryption.decryption(&document, &table, &object.work())?;
    if let Some(opened) = &mut opened_encryption {
        opened.is_confirmed = opened.is_confirmed
            && header == 0
            && CrossReferences::of(&document).name_only_the_encryption_at(opened.handler_start)?;
    }
    document.take_failure()?;
    Ok(Some(Opened {
        document,
        header,
        table,
        left_at_the_count,
        streams: ObjectStreams::within(walk_memory),
        signs,
        encrypted,
        stated_encryption,
        key: opened_encryption,
    }))
}

fn open<'o>(
    object: &Object<'o>,
    encryption_wanted: bool,
    context: &mut ModuleContext,
) -> Result<Option<OpenDocument<'o>>, ModuleError> {
    let opened = opened(object, encryption_wanted, context)?;
    Ok(opened.map(|opened| OpenDocument {
        document: opened.document,
        header: opened.header,
        table: opened.table,
        left_at_the_count: opened.left_at_the_count,
        past_the_count: None,
        streams: opened.streams,
        signs: opened.signs,
        encrypted: opened.encrypted,
        opened_encryption: opened.key,
        next: 0,
        waiting: Waiting::Nothing,
        refused_walk_state_named: false,
        read_by_the_reference: None,
        by_the_format: ReadingByTheFormat::default(),
        read_by_the_format_until: None,
        lzw_streams_left_encoded: false,
    }))
}

impl<'o> OpenDocument<'o> {
    const fn still_encrypted(&self) -> bool {
        self.encrypted && self.opened_encryption.is_none()
    }

    const fn may_be_opened_otherwise(&self) -> bool {
        matches!(&self.opened_encryption, Some(opened) if !opened.is_confirmed)
    }

    fn next_output(&mut self, context: &mut ModuleContext) -> Result<Next<'o>, ModuleError> {
        self.name_refused_walk_state(FoundBy::TheReference, context);
        if self.read_by_the_format_until.is_none() {
            let until = match self.next_output_by_the_reference(context)? {
                Next::Output(output) => return Ok(Next::Output(output)),
                Next::Stopped => Until::TheObjectAt(self.start_of_the_object_last_taken()),
                Next::Ended if self.table.refused_for_memory() => {
                    Until::TheObjectAt(self.start_after_the_last_object_found())
                }
                Next::Ended => Until::TheEnd,
            };
            self.read_by_the_format_until = Some(until);
            if until == Until::TheEnd && self.is_read_beyond_the_reference(context) {
                self.goes_past_the_count(context)?;
                if self.still_encrypted() {
                    return Ok(Next::Output(is_still_encrypted()));
                }
            }
        }
        let until = self.read_by_the_format_until.unwrap_or(Until::TheEnd);
        if let Some(part) = self.next_part_past_the_count(context)? {
            return Ok(Next::Output(ModuleOutput::Part(part)));
        }
        if self.is_read_beyond_the_reference(context) {
            let part = self.extraction().next_part_by_the_format(until, context)?;
            if let Some(part) = part {
                return Ok(Next::Output(ModuleOutput::Part(part)));
            }
        }
        Ok(match until {
            Until::TheObjectAt(_) if !self.table.refused_for_memory() => Next::Stopped,
            Until::TheObjectAt(_) | Until::TheEnd => Next::Ended,
        })
    }

    fn is_read_beyond_the_reference(&self, context: &ModuleContext) -> bool {
        !self.still_encrypted() && is_read_by_the_format_too(context)
    }

    fn goes_past_the_count(&mut self, context: &mut ModuleContext) -> Result<(), ModuleError> {
        if self.left_at_the_count.is_none() && !self.streams.one_was_left_at_the_count() {
            return Ok(());
        }
        self.extraction().objects_are_found_by_the_format(context)?;
        self.past_the_count = PastTheCount::of(
            &self.document,
            &Before {
                table: &self.table,
                left_in_the_document: self.left_at_the_count,
            },
            context,
        )
        .map(Box::new);
        self.with_what_is_past_the_count(|reading, extraction| {
            reading.find_the_objects(extraction, context)
        })
        .transpose()?;
        let Some(past_the_count) = &mut self.past_the_count else {
            return Ok(());
        };
        self.encrypted |= past_the_count.document.encrypt_key_seen();
        past_the_count.document.stop_watching_for_an_encrypt_key();
        Ok(())
    }

    fn with_what_is_past_the_count<T>(
        &mut self,
        read: impl FnOnce(&mut ReadingPastTheCount<'o>, &mut Extraction<'_, 'o>) -> T,
    ) -> Option<T> {
        let mut past_the_count = self.past_the_count.take()?;
        let PastTheCount { document, reading } = &mut *past_the_count;
        let read = read(
            reading,
            &mut Extraction {
                document,
                ..self.extraction()
            },
        );
        self.lzw_streams_left_encoded |= reading.left_an_lzw_stream_encoded();
        self.past_the_count = Some(past_the_count);
        Some(read)
    }

    fn next_part_past_the_count(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<Part<'o>>, ModuleError> {
        let part = self
            .with_what_is_past_the_count(|reading, extraction| {
                reading.next_part(extraction, context)
            })
            .transpose()?
            .flatten();
        if self.past_the_count.is_some() {
            self.name_refused_walk_state(FoundBy::DebarAlone, context);
        }
        Ok(part)
    }

    fn start_after_the_last_object_found(&self) -> u64 {
        self.table
            .objects()
            .iter()
            .filter(|object| object.home == Home::Document)
            .map(|object| object.start.saturating_add(1))
            .max()
            .unwrap_or(0)
    }

    fn start_of_the_object_last_taken(&self) -> u64 {
        self.next
            .checked_sub(1)
            .and_then(|last| self.table.get(last))
            .filter(|object| object.home == Home::Document)
            .map_or(u64::MAX, |object| object.start)
    }

    fn next_output_by_the_reference(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Next<'o>, ModuleError> {
        match std::mem::replace(&mut self.waiting, Waiting::Nothing) {
            Waiting::Nothing => {}
            Waiting::ForTheObject(page_text) => {
                if refused(context) {
                    return Ok(Next::Stopped);
                }
                match page_text_bytes(page_text, context)? {
                    PageTextBytes::Kept(bytes) => {
                        self.waiting = Waiting::ForThePageText;
                        return Ok(Next::Output(child(bytes)));
                    }
                    PageTextBytes::Refused => return Ok(Next::Stopped),
                    PageTextBytes::NotWanted => {}
                }
            }
            Waiting::ForThePageText => {
                if refused(context) {
                    return Ok(Next::Stopped);
                }
            }
        }
        loop {
            if self.next >= self.table.len() {
                return Ok(Next::Ended);
            }
            let index = self.next;
            self.next = self.next.saturating_add(1);
            self.read_by_the_reference = None;
            let extracted = self.extraction().extract(index, Wanted::EveryPart, context);
            if let Some(read) = self.read_by_the_reference.take()
                && self.is_read_beyond_the_reference(context)
            {
                self.by_the_format.remember(index, read, context);
            }
            self.name_refused_walk_state(FoundBy::TheReference, context);
            self.document.take_failure()?;
            match extracted? {
                Extracted::Part { bytes, page_text } => {
                    self.waiting = Waiting::ForTheObject(page_text);
                    return Ok(Next::Output(child(bytes)));
                }
                Extracted::Refused => return Ok(Next::Stopped),
                Extracted::Nothing => {}
            }
        }
    }

    fn extraction(&mut self) -> Extraction<'_, 'o> {
        let still_encrypted = self.still_encrypted();
        Extraction {
            document: &self.document,
            header: self.header,
            table: &mut self.table,
            streams: &mut self.streams,
            signs: &mut self.signs,
            decryption: self
                .opened_encryption
                .as_ref()
                .map(|opened| &opened.decryption),
            crypt_filters: CryptFiltersOfAStream::NotUndone,
            still_encrypted,
            read_by_the_reference: &mut self.read_by_the_reference,
            by_the_format: &mut self.by_the_format,
        }
    }

    fn name_refused_walk_state(&mut self, found_by: FoundBy, context: &mut ModuleContext) {
        if (self.table.refused_for_memory() || self.streams.refused_for_memory())
            && !self.refused_walk_state_named
        {
            self.refused_walk_state_named = true;
            context.reached_silently_where_found(found_by, Limit::RegeneratedReadingMemory);
        }
    }

    fn is_read_again_by_its_crypt_filters(&self) -> bool {
        !self.by_the_format.named_for_their_crypt_filters().is_none()
    }

    fn copy_to_decipher(
        &self,
        most_bytes: u64,
        work: WorkMeter,
    ) -> Result<Option<Vec<u8>>, InputError> {
        let read_apart = self.document.object().clone();
        CopyToDecipher {
            document: &self
                .document
                .read_beside(read_apart.read_again_and_metered_by(work)),
            table: &self.table,
            named: self.by_the_format.named_for_their_crypt_filters(),
        }
        .of_at_most(most_bytes)
    }

    fn ending(&self, context: &ModuleContext) -> Vec<ModuleOutput<'o>> {
        let marked = |mark: Mark| {
            self.table
                .objects()
                .iter()
                .any(|object| object.marks.has(mark))
                || self
                    .past_the_count
                    .as_ref()
                    .is_some_and(|past| past.reading.one_was_marked_before(mark))
        };
        let facts = facts_told(marked, self.signs, context);
        let mut outputs: Vec<ModuleOutput<'o>> =
            facts.into_iter().map(ModuleOutput::Fact).collect();
        if self.lzw_streams_left_encoded || self.by_the_format.left_an_lzw_stream_encoded() {
            outputs.push(ModuleOutput::SwitchedOff(LeftByASwitch::LzwStreams));
        }
        outputs
    }
}

pub fn facts_told(
    marked: impl Fn(Mark) -> bool,
    signs: DocumentSigns,
    context: &ModuleContext,
) -> Vec<Fact> {
    let mut facts = Vec::new();
    if context.facts_wanted() {
        if marked(Mark::EmbeddedFile) {
            facts.push(Fact::DocumentAction(DocumentAction::AttachesFile));
        }
        if signs.launches_a_program {
            facts.push(Fact::DocumentAction(DocumentAction::LaunchesProgram));
        }
        if signs.opens_with_an_action {
            facts.push(Fact::DocumentAction(DocumentAction::ActsOnOpening));
        }
        if marked(Mark::JavaScript) {
            facts.push(Fact::Script(ScriptLanguage::JavaScript));
        }
    }
    if signs.common_name_escaped {
        facts.push(Fact::ObfuscatedNames);
    }
    facts
}

fn refused(context: &ModuleContext) -> bool {
    matches!(context.last_part(), Some(PartOutcome::Refused(_)))
}

const fn is_still_encrypted<'o>() -> ModuleOutput<'o> {
    ModuleOutput::Fact(Fact::Encrypted {
        content: EncryptedContent::Document,
        decryptable: false,
    })
}

fn child(bytes: PartBytes<'_>) -> ModuleOutput<'_> {
    ModuleOutput::Part(Part {
        bytes,
        role: PartRole::Child {
            kind: None,
            found_by: FoundBy::TheReference,
        },
    })
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;
    use std::io::Write as _;

    use debar_image::ObjectKind;
    use debar_matching::{ByteWork, DecodingWork, WorkMeter};
    use debar_platform::input::ObjectBytes;
    use flate2::Compression;
    use flate2::write::ZlibEncoder;

    use super::DocumentParts;
    use crate::byte_store::StoreInMemory;
    use crate::context::{ContextOfTheObject, ModuleContext};
    use crate::held_bytes::ProducedBytesHeld;
    use crate::limits::Room;
    use crate::module::{ModuleOutput, PartBytes, PartSource};
    use crate::object::Object;
    use crate::rtf::DEFAULT_DEEPEST_RTF_OBJECT_DATA;

    const ROOM: u64 = 64 * 1024;
    const SCRIPT_BYTES: usize = 40 * 1024;

    fn context(held: &ProducedBytesHeld) -> ModuleContext<'_> {
        context_within(held, None, ROOM, WorkMeter::unlimited())
    }

    fn context_within(
        held: &ProducedBytesHeld,
        scan_bytes_left: Option<u64>,
        room_to_produce: u64,
        work: WorkMeter,
    ) -> ModuleContext<'_> {
        ModuleContext::new(
            ContextOfTheObject {
                room: Room {
                    scan_time_spent: false,
                    largest_file: None,
                    scan_bytes_left,
                    files_left: None,
                },
                room_to_produce,
                most_files: None,
                deepest_level: 16,
                most_decoded_script_bytes: None,
                largest_page_normalised: None,
                largest_page_without_tags: None,
                largest_text_normalised: None,
                largest_vba_module: None,
                deepest_rtf_object_data: DEFAULT_DEEPEST_RTF_OBJECT_DATA,
                largest_decoder_history: 0,
                found_inside_another: false,
                facts_wanted: false,
                records_wanted: false,
                current_kind: ObjectKind::Pdf,
                text_normalised_in_pieces_of: None,
            },
            None,
            work,
            held,
            &crate::DecoderHistoryHeld::default(),
            &crate::BoundedMemory::default(),
        )
        .keeping_produced_bytes_in(&StoreInMemory)
    }

    fn script(number: usize) -> Vec<u8> {
        let mut script = format!("var script{number} = '").into_bytes();
        script.resize(
            SCRIPT_BYTES,
            b'a'.saturating_add(u8::try_from(number).unwrap()),
        );
        script.extend_from_slice(b"';");
        script
    }

    fn pdf_with_scripts_in_an_object_stream_larger_than_the_room(scripts: usize) -> Vec<u8> {
        let bodies: Vec<Vec<u8>> = (0..scripts)
            .map(|number| {
                [
                    b"<< /S /JavaScript /JS (".as_slice(),
                    &script(number),
                    b") >>\n",
                ]
                .concat()
            })
            .collect();
        let mut header = String::new();
        let mut offset = 0usize;
        for (number, body) in (1000..).zip(&bodies) {
            write!(header, "{number} {offset} ").unwrap();
            offset = offset.saturating_add(body.len());
        }
        let mut decoded = header.clone().into_bytes();
        decoded.extend(bodies.concat());
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&decoded).unwrap();
        let data = encoder.finish().unwrap();
        let mut document = format!(
            "%PDF-1.5\n1 0 obj\n<< /Type/ObjStm /N {scripts} /First {} /Filter /FlateDecode /Length {}>>\nstream\n",
            header.len(),
            data.len()
        )
        .into_bytes();
        document.extend_from_slice(&data);
        document.extend_from_slice(b"\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n");
        document
    }

    #[test]
    fn what_a_pdf_holds_and_each_part_it_hands_on_stay_within_the_produced_bytes_room() {
        const SCRIPTS: usize = 4;
        let document = pdf_with_scripts_in_an_object_stream_larger_than_the_room(SCRIPTS);
        let held = ProducedBytesHeld::default();
        let mut parts = DocumentParts::Unopened(Object::held(document, WorkMeter::unlimited()));
        let mut scripts_handed_on = Vec::new();

        while let Some(output) = parts.next(&mut context(&held)).unwrap() {
            let ModuleOutput::Part(part) = output else {
                continue;
            };
            let handed_on = match &part.bytes {
                PartBytes::Produced(bytes) => bytes.clone(),
                PartBytes::Regenerable(bytes) => {
                    let mut all = vec![0u8; usize::try_from(bytes.length()).unwrap()];
                    bytes.read_at(0, &mut all).unwrap();
                    all
                }
                PartBytes::Kept(bytes)
                | PartBytes::KeptCopy { kept: bytes, .. }
                | PartBytes::Decoded { kept: bytes, .. } => {
                    let mut all = vec![0u8; usize::try_from(bytes.length()).unwrap()];
                    bytes.read_at(0, &mut all).unwrap();
                    all
                }
                PartBytes::Window { .. } | PartBytes::HeldElsewhere { .. } => Vec::new(),
            };
            let produced = match &part.bytes {
                PartBytes::Produced(bytes) => bytes.length(),
                _ => 0,
            };
            assert!(
                held.bytes().saturating_add(produced) <= ROOM,
                "{} bytes held and {produced} handed on, in a room of {ROOM}",
                held.bytes()
            );
            if handed_on.starts_with(b"var script") {
                scripts_handed_on.push(handed_on);
            }
        }

        assert_eq!(
            scripts_handed_on,
            (0..SCRIPTS).map(script).collect::<Vec<_>>()
        );
    }

    fn page_of_content(content: &[u8]) -> Vec<u8> {
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(content).unwrap();
        let data = encoder.finish().unwrap();
        let mut document = format!(
            "%PDF-1.4\n1 0 obj\n<< /Type /Page /Contents 2 0 R >>\nendobj\n2 0 obj\n<< /Filter /FlateDecode /Length {} >>\nstream\n",
            data.len()
        )
        .into_bytes();
        document.extend_from_slice(&data);
        document.extend_from_slice(b"\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n");
        document
    }

    #[test]
    fn page_content_is_decoded_once_and_its_page_text_read_from_the_kept_content() {
        const CONTENT_BYTES: usize = 80 * 1024;
        const ROOM_FOR_A_PART: u64 = 100 * 1024;
        const ROOM_TO_PRODUCE: u64 = 1024 * 1024;
        let mut content = Vec::new();
        let mut line = 0usize;
        while content.len() < CONTENT_BYTES {
            content.extend_from_slice(
                format!("BT 72 712 Td (line {line} of the page) Tj ET\n").as_bytes(),
            );
            line = line.saturating_add(1);
        }
        content.truncate(CONTENT_BYTES);
        let kept_and_work_spent = |content: &[u8]| {
            let work = WorkMeter::unlimited();
            let held = ProducedBytesHeld::default();
            let mut parts =
                DocumentParts::Unopened(Object::held(page_of_content(content), work.clone()));
            let mut kept = 0usize;

            while let Some(output) = parts
                .next(&mut context_within(
                    &held,
                    Some(ROOM_FOR_A_PART),
                    ROOM_TO_PRODUCE,
                    work.clone(),
                ))
                .unwrap()
            {
                if let ModuleOutput::Part(part) = output
                    && matches!(part.bytes, PartBytes::Kept(_))
                {
                    kept = kept.saturating_add(1);
                }
            }

            (kept, work.spent())
        };

        let (kept, spent) = kept_and_work_spent(&content);
        let (_, spent_with_one_line) = kept_and_work_spent(b"BT (one line) Tj ET\n");
        let spent_on_the_content = spent - spent_with_one_line;
        let bytes = u64::try_from(CONTENT_BYTES).unwrap();
        let from_bytes = u64::try_from(page_of_content(&content).len()).unwrap();
        let decoding = WorkMeter::unlimited();
        decoding.charge_bytes(ByteWork::Decoded, bytes);
        decoding.charge_decoding(DecodingWork::Inflated { from_bytes, bytes });
        let one_decoding = decoding.spent();
        assert_eq!(
            kept, 2,
            "the content and its page text are both kept and handed on"
        );
        assert!(
            spent_on_the_content < one_decoding * 3 / 2,
            "{spent_on_the_content} work units charged, beyond a page of one line, for {one_decoding} a decoding of the content"
        );
    }
}
