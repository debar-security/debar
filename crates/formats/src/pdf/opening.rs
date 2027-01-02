use std::rc::Rc;

use debar_platform::input::{InputError, ObjectBytes};

use crate::context::ModuleContext;
use crate::document_at_a_hook_point::DocumentPointReached;
use crate::held_bytes::BoundedMemory;
use crate::module::{ModuleError, ModuleOutput};
use crate::object::Object;
use crate::pdf::cross_reference::CrossReferences;
use crate::pdf::document::{DocumentBytes, RoomForPages};
use crate::pdf::document_flags::{DocumentFlag, DocumentFlags};
use crate::pdf::document_seen_by_programs::DocumentSeenByPrograms;
use crate::pdf::encryption::ends_with_an_encrypt_key;
use crate::pdf::object_dictionary::read_objects;
use crate::pdf::object_streams::ObjectStreams;
use crate::pdf::objects::{LeftAtTheCount, ObjectTable, find_objects};
use crate::pdf::searchable::Searchable;
use crate::pdf::security_handler::{EncryptionTried, StatedEncryption};
use crate::pdf::trailer::Trailer;

const HEADER: &[u8] = b"%PDF-";
const HEADER_SEARCHED_WITHIN: u64 = 1032;
const SHORTEST_VERSION_MARK: u64 = 8;

pub struct Opening<'o> {
    object: Object<'o>,
    document: DocumentBytes<'o>,
    header: u64,
    flags: DocumentFlags,
    walk_memory: BoundedMemory,
    encryption_wanted: bool,
    seen_by_programs: Option<SeenBeforeItsObjects>,
}

struct SeenBeforeItsObjects {
    document: Rc<DocumentSeenByPrograms>,
    trailer: TrailerRead,
}

struct TrailerRead {
    trailer: Trailer,
    stated_encryption: StatedEncryption,
}

impl TrailerRead {
    fn of(
        object: &Object<'_>,
        document: &DocumentBytes<'_>,
        flags: &mut DocumentFlags,
    ) -> Result<Self, InputError> {
        let trailer = Trailer::of(object, document)?;
        let stated_encryption = StatedEncryption::at_the_end_of(&trailer);
        if stated_encryption.is_stated() {
            flags.set(DocumentFlag::Encrypted);
        }
        Ok(Self {
            trailer,
            stated_encryption,
        })
    }

    fn seek_its_cross_reference(&self, document: &DocumentBytes<'_>, flags: &mut DocumentFlags) {
        if !self.trailer.leads_to_a_cross_reference(document) {
            flags.set(DocumentFlag::CrossReferenceNotFound);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WordOnEncryption {
    AsRead,
    LeftByAProgram,
}

pub struct ObjectsFound<'o> {
    pub document: DocumentBytes<'o>,
    pub header: u64,
    pub table: ObjectTable,
    pub left_at_the_count: Option<LeftAtTheCount>,
    pub streams: ObjectStreams<'o>,
    pub flags: DocumentFlags,
    pub encrypted: bool,
    pub encryption: EncryptionTried,
    pub word_on_encryption: WordOnEncryption,
    pub seen_by_programs: Option<Rc<DocumentSeenByPrograms>>,
}

impl<'o> Opening<'o> {
    pub fn of(
        object: &Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Option<Self>, ModuleError> {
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
        let walk_memory = context.regenerated_reading().clone();
        let encryption_wanted = context.records_wanted() || context.facts_wanted();
        let mut document = DocumentBytes::new(from_the_header);
        document.keep_its_pages_in(room_for_pages);
        document.keep_an_inflater_within(&walk_memory);
        if encryption_wanted {
            document.watch_for_an_encrypt_key();
        }
        Ok(Some(Self {
            object: object.clone(),
            document,
            header,
            flags: flags_of_the_header(&first, header),
            walk_memory,
            encryption_wanted,
            seen_by_programs: None,
        }))
    }

    pub fn point_before_its_objects(&mut self) -> Result<ModuleOutput<'o>, ModuleError> {
        let trailer = TrailerRead::of(&self.object, &self.document, &mut self.flags)?;
        trailer.seek_its_cross_reference(&self.document, &mut self.flags);
        self.document.take_failure()?;
        let document = Rc::new(DocumentSeenByPrograms::without_objects(
            self.header,
            self.document.length(),
            &self.walk_memory,
        ));
        document.show_flags(self.flags);
        let seen: Rc<DocumentSeenByPrograms> = Rc::clone(&document);
        self.seen_by_programs = Some(SeenBeforeItsObjects { document, trailer });
        Ok(ModuleOutput::DocumentHookPoint {
            reached: DocumentPointReached::BeforeItsObjectsAreFound,
            document: seen,
        })
    }

    pub fn finds_its_objects(self) -> Result<ObjectsFound<'o>, ModuleError> {
        let Self {
            object,
            mut document,
            header,
            mut flags,
            walk_memory,
            encryption_wanted,
            seen_by_programs,
        } = self;
        let mut word_on_encryption = WordOnEncryption::AsRead;
        if let Some(seen) = &seen_by_programs {
            let left = seen.document.flags_left();
            if left.differ_on(flags, [DocumentFlag::Encrypted, DocumentFlag::Decryptable]) {
                word_on_encryption = WordOnEncryption::LeftByAProgram;
            }
            flags = left;
        }
        let mut table = ObjectTable::within(&walk_memory);
        let left_at_the_count = find_objects(&document, 0, &mut table);
        if left_at_the_count.is_some() {
            flags.set(DocumentFlag::ObjectsPastTheCount);
        }
        let (seen_by_programs, mut trailer) = match seen_by_programs {
            Some(seen) => (Some(seen.document), seen.trailer),
            None => (None, TrailerRead::of(&object, &document, &mut flags)?),
        };
        let mut stated_before_a_hint_table = false;
        read_objects(&document, &mut table, &mut flags, &mut |hint_table| {
            stated_before_a_hint_table |= trailer
                .stated_encryption
                .replaced_by_the_trailer_before(hint_table, &document);
        });
        if stated_before_a_hint_table {
            flags.set(DocumentFlag::Encrypted);
        }
        let encrypted = encryption_wanted && {
            let in_the_trailer_window = ends_with_an_encrypt_key(&document);
            in_the_trailer_window || document.encrypt_key_seen()
        };
        document.stop_watching_for_an_encrypt_key();
        if seen_by_programs.is_none() {
            trailer.seek_its_cross_reference(&document, &mut flags);
        }
        let mut encryption = trailer.stated_encryption.tried_with_the_empty_password(
            &document,
            &table,
            &object.work(),
        )?;
        if let EncryptionTried::Opened(opened) = &mut encryption {
            opened.is_confirmed = opened.is_confirmed
                && header == 0
                && CrossReferences::of(&document)
                    .name_only_the_encryption_at(opened.handler_start)?;
            flags.set(DocumentFlag::Decryptable);
        }
        document.take_failure()?;
        Ok(ObjectsFound {
            document,
            header,
            table,
            left_at_the_count,
            streams: ObjectStreams::within(&walk_memory),
            flags,
            encrypted,
            encryption,
            word_on_encryption,
            seen_by_programs,
        })
    }
}

fn flags_of_the_header(first: &[u8], header: u64) -> DocumentFlags {
    let mut flags = DocumentFlags::default();
    let version_at = header.saturating_add(Searchable::length(HEADER));
    let version = [0, 1, 2].map(|place| first.byte_or_nul(version_at.saturating_add(place)));
    if !matches!(version, [b'1', b'.', b'1'..=b'9']) {
        flags.set(DocumentFlag::VersionUnusual);
    }
    if header > 0 {
        flags.set(DocumentFlag::HeaderNotFirst);
    }
    flags
}
