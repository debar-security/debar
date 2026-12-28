#![forbid(unsafe_code)]
#![allow(clippy::arithmetic_side_effects)]

use std::alloc::System;
use std::io::Write as _;
use std::rc::Rc;

use cap::Cap;
use debar_formats::{
    BoundedMemory, ByteStore, ContentBeingScanned, ContextOfTheObject,
    DEFAULT_DEEPEST_RTF_OBJECT_DATA, DecoderHistoryHeld, FormatModule, Limit, MAIL_MESSAGES,
    ModuleContext, ModuleOutput, NamesOfMailParts, OLE2_DOCUMENTS, Object, PDF_DOCUMENTS,
    PDF_STREAM_DECODING_HELD_BYTES, PartBytes, PartRole, ProducedBytesHeld, Production, Reached,
    Room, SoughtInAText, StoreError, StoreFault, TextsInMail, ZIP_ARCHIVES,
};
use debar_image::{Image, ImageBuilder, MagicTable, ObjectKind, TypeMagic};
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};
use flate2::Compression;
use flate2::write::ZlibEncoder;

#[path = "../../../acceptance/tests/builders/encrypted_pdf.rs"]
#[allow(dead_code, clippy::unwrap_used, clippy::indexing_slicing)]
mod encrypted_pdf;

use encrypted_pdf::{Handler, Part, encrypted_pdf};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const KIBIBYTE: usize = 1024;
const MEBIBYTE: usize = 1024 * KIBIBYTE;
const WORKING_STATE_BYTES: usize = 256 * KIBIBYTE;
const UNBOUNDED_ROOM: u64 = u64::MAX;

type Outcome = Result<(), Box<dyn std::error::Error>>;

struct CountingOnly;

struct Counted(u64);

impl ByteStore for CountingOnly {
    fn produce(&self) -> Result<Box<dyn Production>, StoreError> {
        Ok(Box::new(Counted(0)))
    }

    fn memory_it_can_give_back(&self) -> u64 {
        0
    }

    fn give_back_memory(&self, _bytes: u64) {}
}

impl Production for Counted {
    fn write(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        self.0 = self.0.saturating_add(bytes.length());
        Ok(())
    }

    fn length(&self) -> u64 {
        self.0
    }

    fn read_back(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        Err(InputError::BeyondTheEnd {
            offset,
            wanted: into.length(),
            length: 0,
        })
    }

    fn kept_whole(&self) -> Result<(), &StoreFault> {
        Ok(())
    }

    fn finished(self: Box<Self>) -> Rc<dyn ObjectBytes> {
        Rc::new(Self(0))
    }
}

impl ObjectBytes for Counted {
    fn length(&self) -> u64 {
        0
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        Err(InputError::BeyondTheEnd {
            offset,
            wanted: into.length(),
            length: 0,
        })
    }
}

struct Settings {
    kind: ObjectKind,
    most_files: Option<u64>,
    room_to_produce: u64,
    regenerated_reading: BoundedMemory,
    work: WorkMeter,
    type_magic: Option<TypeMagic<'static>>,
    names_of_mail_parts: NamesOfMailParts,
    texts_in_mail: TextsInMail,
    content_being_scanned: ContentBeingScanned,
}

impl Settings {
    fn unbounded(kind: ObjectKind) -> Self {
        Self {
            kind,
            most_files: None,
            room_to_produce: UNBOUNDED_ROOM,
            regenerated_reading: BoundedMemory::bounded_by(None),
            work: WorkMeter::unlimited(),
            type_magic: None,
            names_of_mail_parts: NamesOfMailParts::Tested,
            texts_in_mail: TextsInMail::NotReadAsPages,
            content_being_scanned: ContentBeingScanned::Required,
        }
    }

    fn context<'s>(&self, held: &'s ProducedBytesHeld) -> ModuleContext<'s> {
        ModuleContext::new(
            ContextOfTheObject {
                room: Room {
                    scan_time_spent: false,
                    largest_file: None,
                    scan_bytes_left: None,
                    files_left: self.most_files,
                },
                room_to_produce: self.room_to_produce,
                most_files: self.most_files,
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
                current_kind: self.kind,
                text_normalised_in_pieces_of: None,
            },
            None,
            self.work.clone(),
            held,
            &DecoderHistoryHeld::default(),
            &self.regenerated_reading,
        )
        .keeping_produced_bytes_in(&CountingOnly)
        .typing_by(self.type_magic)
        .testing_the_names_of_mail_parts(self.names_of_mail_parts)
        .reading_texts_in_mail(self.texts_in_mail)
        .scanning(self.content_being_scanned)
    }
}

struct Walked {
    most_held_at_once: usize,
    outputs: usize,
    views: usize,
    parts: usize,
    kept_parts: usize,
    names: usize,
    texts_read_as_pages: usize,
    work_spent: u64,
    refusals: Vec<Reached>,
}

impl Walked {
    fn named(&self, limit: Limit) -> bool {
        self.refusals.iter().any(|reached| {
            matches!(reached, Reached::Alerting(named) | Reached::Silently(named) if *named == limit)
        })
    }
}

fn walked(
    module: &dyn FormatModule,
    file: Vec<u8>,
    settings: &Settings,
) -> Result<Walked, Box<dyn std::error::Error>> {
    let held = ProducedBytesHeld::default();
    let object = Object::held(file, settings.work.clone());
    let work_before = settings.work.spent();
    let raising_what_is_held_to_the_most_held_so_far = Vec::<u8>::with_capacity(
        ALLOCATOR
            .max_allocated()
            .saturating_sub(ALLOCATOR.allocated()),
    );
    let before = ALLOCATOR.allocated();
    let mut refusals = Vec::new();
    let mut opening = settings.context(&held);
    let mut parts = module.open(object, &mut opening)?;
    refusals.extend(opening.into_refusals());
    let mut outputs = 0usize;
    let mut views = 0usize;
    let mut parts_scanned = 0usize;
    let mut kept_parts = 0usize;
    let mut names = 0usize;
    let mut texts_read_as_pages = 0usize;
    loop {
        let mut context = settings.context(&held);
        let output = parts.next(&mut context)?;
        refusals.extend(context.into_refusals());
        let Some(output) = output else {
            break;
        };
        if let ModuleOutput::Part(part) = &output
            && matches!(part.role, PartRole::View { .. })
        {
            views = views.saturating_add(1);
        }
        if let ModuleOutput::Part(part) = &output {
            parts_scanned = parts_scanned.saturating_add(1);
            kept_parts =
                kept_parts.saturating_add(usize::from(matches!(part.bytes, PartBytes::Kept(_))));
        }
        if let ModuleOutput::Entry(entry) = &output {
            names = names.saturating_add(usize::from(entry.name.is_some()));
        }
        if let ModuleOutput::TextReadAsAPage(_) = &output {
            texts_read_as_pages = texts_read_as_pages.saturating_add(1);
        }
        if let ModuleOutput::Part(_) | ModuleOutput::Entry(_) = output {
            outputs = outputs.saturating_add(1);
        }
    }
    drop(parts);
    let most_held_at_once = ALLOCATOR.max_allocated().saturating_sub(before);
    drop(raising_what_is_held_to_the_most_held_so_far);
    Ok(Walked {
        most_held_at_once,
        outputs,
        views,
        parts: parts_scanned,
        kept_parts,
        names,
        texts_read_as_pages,
        work_spent: settings.work.spent().saturating_sub(work_before),
        refusals,
    })
}

fn put(file: &mut [u8], at: usize, field: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    let end = at.checked_add(field.len()).ok_or("the field fits")?;
    file.get_mut(at..end)
        .ok_or("the field lies inside the file")?
        .copy_from_slice(field);
    Ok(())
}

const OLE2_SIGNATURE: [u8; 8] = [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];
const END_OF_CHAIN: u32 = 0xffff_fffe;
const FREE_SECTOR: u32 = 0xffff_ffff;
const FAT_SECTOR: u32 = 0xffff_fffd;
const NO_ENTRY: u32 = 0xffff_ffff;

fn ole2_whose_root_child_lies_past_the_directorys_end(
    length: usize,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut file = vec![0u8; length];
    put(&mut file, 0, &OLE2_SIGNATURE)?;
    put(&mut file, 0x1e, &9u16.to_le_bytes())?;
    put(&mut file, 0x20, &1u16.to_le_bytes())?;
    put(&mut file, 0x2c, &1u32.to_le_bytes())?;
    put(&mut file, 0x30, &0u32.to_le_bytes())?;
    put(&mut file, 0x38, &4096u32.to_le_bytes())?;
    put(&mut file, 0x3c, &END_OF_CHAIN.to_le_bytes())?;
    put(&mut file, 0x44, &END_OF_CHAIN.to_le_bytes())?;
    put(&mut file, 0x4c, &1u32.to_le_bytes())?;
    for slot in 1..109usize {
        put(&mut file, 0x4c + slot * 4, &FREE_SECTOR.to_le_bytes())?;
    }
    let root = 512usize;
    for (unit, letter) in "Root Entry".encode_utf16().enumerate() {
        put(&mut file, root + unit * 2, &letter.to_le_bytes())?;
    }
    put(&mut file, root + 64, &22u16.to_le_bytes())?;
    put(&mut file, root + 66, &[5])?;
    put(&mut file, root + 68, &NO_ENTRY.to_le_bytes())?;
    put(&mut file, root + 72, &NO_ENTRY.to_le_bytes())?;
    let highest_unit = u32::try_from(length.saturating_sub(512) >> 1)?;
    put(&mut file, root + 76, &highest_unit.to_le_bytes())?;
    put(&mut file, root + 116, &END_OF_CHAIN.to_le_bytes())?;
    let fat = 1024usize;
    put(&mut file, fat, &END_OF_CHAIN.to_le_bytes())?;
    put(&mut file, fat + 4, &FAT_SECTOR.to_le_bytes())?;
    for slot in 2..128usize {
        put(&mut file, fat + slot * 4, &FREE_SECTOR.to_le_bytes())?;
    }
    Ok(file)
}

#[test]
fn an_ole2_directory_index_past_the_end_of_the_directory_chain_holds_no_chain_past_its_end()
-> Outcome {
    let length = 4 * MEBIBYTE;
    let reading_memory = 512 * KIBIBYTE;
    let file = ole2_whose_root_child_lies_past_the_directorys_end(length)?;
    let settings = Settings {
        regenerated_reading: BoundedMemory::bounded_by(Some(u64::try_from(reading_memory)?)),
        ..Settings::unbounded(ObjectKind::Ole2)
    };

    let walked = walked(&OLE2_DOCUMENTS, file, &settings)?;

    assert!(
        walked.most_held_at_once <= reading_memory + WORKING_STATE_BYTES,
        "{} bytes held at once walking a {length} byte document",
        walked.most_held_at_once
    );
    Ok(())
}

#[test]
fn an_ole2_walk_whose_visited_entries_do_not_fit_the_regenerated_reading_memory_names_it() -> Outcome
{
    let length = 4 * MEBIBYTE;
    let file = ole2_whose_root_child_lies_past_the_directorys_end(length)?;
    let settings = Settings {
        regenerated_reading: BoundedMemory::bounded_by(Some(1024)),
        ..Settings::unbounded(ObjectKind::Ole2)
    };

    let walked = walked(&OLE2_DOCUMENTS, file, &settings)?;

    assert!(
        walked.named(Limit::RegeneratedReadingMemory),
        "{:?}",
        walked.refusals
    );
    assert!(
        walked.most_held_at_once <= WORKING_STATE_BYTES,
        "{} bytes held at once walking a {length} byte document",
        walked.most_held_at_once
    );
    Ok(())
}

fn filled_up_to(file: &mut Vec<u8>, length: usize, line: &[u8]) {
    while file.len().saturating_add(line.len()) <= length {
        file.extend_from_slice(line);
    }
}

#[test]
fn a_message_of_uuencode_begin_lines_holds_no_list_of_its_blocks() -> Outcome {
    let length = 2 * MEBIBYTE;
    let mut file = Vec::with_capacity(length);
    file.extend_from_slice(b"From: a@example.com\nSubject: b\n\n");
    filled_up_to(&mut file, length, b"begin 644 a\n");
    let settings = Settings {
        most_files: Some(10_000),
        ..Settings::unbounded(ObjectKind::Mail)
    };

    let walked = walked(&MAIL_MESSAGES, file, &settings)?;

    assert!(
        walked.most_held_at_once <= WORKING_STATE_BYTES,
        "{} bytes held at once walking a {length} byte message",
        walked.most_held_at_once
    );
    Ok(())
}

#[test]
fn a_mailbox_of_separator_lines_holds_no_list_of_its_separators() -> Outcome {
    let length = 2 * MEBIBYTE;
    let mut file = Vec::with_capacity(length);
    file.extend_from_slice(b"From a\n\n");
    filled_up_to(&mut file, length, b"From \n");
    let settings = Settings {
        most_files: Some(10_000),
        ..Settings::unbounded(ObjectKind::Mail)
    };

    let walked = walked(&MAIL_MESSAGES, file, &settings)?;

    assert!(
        walked.most_held_at_once <= WORKING_STATE_BYTES,
        "{} bytes held at once walking a {length} byte mailbox",
        walked.most_held_at_once
    );
    Ok(())
}

#[test]
fn a_mailbox_of_messages_of_one_uuencoded_block_holds_its_plans_within_the_regenerated_reading_memory()
-> Outcome {
    let length = 2 * MEBIBYTE;
    let reading_memory = 64 * KIBIBYTE;
    let mut file = Vec::with_capacity(length);
    filled_up_to(&mut file, length, b"From a\n\nbegin 644 a\n#86)C\nend\n\n");
    let settings = Settings {
        regenerated_reading: BoundedMemory::bounded_by(Some(u64::try_from(reading_memory)?)),
        ..Settings::unbounded(ObjectKind::Mail)
    };

    let walked = walked(&MAIL_MESSAGES, file, &settings)?;

    assert!(
        walked.named(Limit::RegeneratedReadingMemory),
        "{:?}",
        walked.refusals
    );
    assert!(walked.outputs > 0);
    assert!(
        walked.most_held_at_once <= reading_memory + WORKING_STATE_BYTES,
        "{} bytes held at once walking a {length} byte mailbox",
        walked.most_held_at_once
    );
    Ok(())
}

fn zip_of_empty_members(members: usize) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    const LOCAL: usize = 31;
    const CENTRAL: usize = 47;
    let length = members * (LOCAL + CENTRAL) + 22;
    let mut file = Vec::with_capacity(length);
    for _ in 0..members {
        file.extend_from_slice(b"PK\x03\x04");
        file.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        file.extend_from_slice(&[0; 12]);
        file.extend_from_slice(&1u16.to_le_bytes());
        file.extend_from_slice(&0u16.to_le_bytes());
        file.push(b'a');
    }
    let central_start = u32::try_from(file.len())?;
    for member in 0..members {
        file.extend_from_slice(b"PK\x01\x02");
        file.extend_from_slice(&[20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        file.extend_from_slice(&[0; 12]);
        file.extend_from_slice(&1u16.to_le_bytes());
        file.extend_from_slice(&[0; 12]);
        file.extend_from_slice(&u32::try_from(member * LOCAL)?.to_le_bytes());
        file.push(b'a');
    }
    let central_length = u32::try_from(file.len())?.saturating_sub(central_start);
    let count = u16::try_from(members.min(usize::from(u16::MAX)))?;
    file.extend_from_slice(b"PK\x05\x06");
    file.extend_from_slice(&[0; 4]);
    file.extend_from_slice(&count.to_le_bytes());
    file.extend_from_slice(&count.to_le_bytes());
    file.extend_from_slice(&central_length.to_le_bytes());
    file.extend_from_slice(&central_start.to_le_bytes());
    file.extend_from_slice(&[0; 2]);
    Ok(file)
}

#[test]
fn a_zip_whose_central_records_do_not_fit_the_regenerated_reading_memory_names_it() -> Outcome {
    let members = 50_000;
    let room = 64 * KIBIBYTE;
    let file = zip_of_empty_members(members)?;
    let settings = Settings {
        regenerated_reading: BoundedMemory::bounded_by(Some(u64::try_from(room)?)),
        ..Settings::unbounded(ObjectKind::Zip)
    };

    let walked = walked(&ZIP_ARCHIVES, file, &settings)?;

    assert!(
        walked.named(Limit::RegeneratedReadingMemory),
        "{:?}",
        walked.refusals
    );
    assert!(
        walked.most_held_at_once <= room + WORKING_STATE_BYTES,
        "{} bytes held at once listing {members} members",
        walked.most_held_at_once
    );
    Ok(())
}

#[test]
fn a_zip_whose_central_records_fit_the_regenerated_reading_memory_lists_every_member() -> Outcome {
    let members = 100;
    let file = zip_of_empty_members(members)?;
    let settings = Settings {
        regenerated_reading: BoundedMemory::bounded_by(Some(u64::try_from(64 * KIBIBYTE)?)),
        room_to_produce: 0,
        ..Settings::unbounded(ObjectKind::Zip)
    };

    let walked = walked(&ZIP_ARCHIVES, file, &settings)?;

    assert!(
        !walked.named(Limit::RegeneratedReadingMemory),
        "{:?}",
        walked.refusals
    );
    assert!(
        walked.outputs >= members,
        "{} outputs for {members} members",
        walked.outputs
    );
    Ok(())
}

fn pdf_of_objects(objects: usize) -> Vec<u8> {
    let mut pdf = b"%PDF-1.4\n".to_vec();
    for number in 1..=objects {
        pdf.extend_from_slice(format!("{number} 0 obj<</Filter[/AHx/AHx]>>endobj\n").as_bytes());
    }
    pdf.extend_from_slice(b"trailer<</Root 1 0 R>>\n%%EOF\n");
    pdf
}

#[test]
fn a_pdf_whose_object_table_does_not_fit_the_regenerated_reading_memory_names_it() -> Outcome {
    let objects = 50_000;
    let room = 64 * KIBIBYTE;
    let settings = Settings {
        regenerated_reading: BoundedMemory::bounded_by(Some(u64::try_from(room)?)),
        ..Settings::unbounded(ObjectKind::Pdf)
    };

    let walked = walked(&PDF_DOCUMENTS, pdf_of_objects(objects), &settings)?;

    assert!(
        walked.named(Limit::RegeneratedReadingMemory),
        "{:?}",
        walked.refusals
    );
    assert!(
        walked.most_held_at_once <= room + WORKING_STATE_BYTES,
        "{} bytes held at once finding {objects} objects",
        walked.most_held_at_once
    );
    Ok(())
}

#[test]
fn a_pdf_whose_object_table_fits_the_regenerated_reading_memory_names_no_limit() -> Outcome {
    let settings = Settings {
        regenerated_reading: BoundedMemory::bounded_by(Some(u64::try_from(64 * KIBIBYTE)?)),
        ..Settings::unbounded(ObjectKind::Pdf)
    };

    let walked = walked(&PDF_DOCUMENTS, pdf_of_objects(100), &settings)?;

    assert!(
        !walked.named(Limit::RegeneratedReadingMemory),
        "{:?}",
        walked.refusals
    );
    Ok(())
}

fn run_length_encoded(data: &[u8]) -> Vec<u8> {
    let mut encoded = Vec::new();
    for run in data.chunks(128) {
        encoded.push(u8::try_from(run.len() - 1).unwrap_or(0));
        encoded.extend_from_slice(run);
    }
    encoded.push(128);
    encoded
}

fn pdf_of_object_streams_decoded_again(streams: usize) -> Vec<u8> {
    let mut stream = b"1 0 <<>>".to_vec();
    for _ in 0..62 {
        stream = run_length_encoded(&stream);
    }
    let mut stream: Vec<u8> = stream
        .iter()
        .flat_map(|byte| format!("{byte:02X}").into_bytes())
        .collect();
    stream.push(b'>');
    let filters = format!("/AHx{}", "/RL".repeat(62));
    let mut pdf = b"%PDF-1.4\n".to_vec();
    for number in 1..=streams {
        pdf.extend_from_slice(
            format!(
                "{number} 0 obj<</Type/ObjStm/N 1/First 4/Length {}/Filter[{filters}/JPXDecode]>>stream\n",
                stream.len()
            )
            .as_bytes(),
        );
        pdf.extend_from_slice(&stream);
        pdf.extend_from_slice(b"\nendstream endobj\n");
    }
    pdf.extend_from_slice(b"trailer<</Root 1 0 R>>\n%%EOF\n");
    pdf
}

#[test]
fn a_pdf_whose_object_streams_decoded_again_do_not_fit_the_regenerated_reading_memory_names_it()
-> Outcome {
    let streams = 20_000;
    let room = MEBIBYTE;
    let settings = Settings {
        regenerated_reading: BoundedMemory::bounded_by(Some(u64::try_from(room)?)),
        ..Settings::unbounded(ObjectKind::Pdf)
    };
    let bounded = walked(
        &PDF_DOCUMENTS,
        pdf_of_object_streams_decoded_again(streams),
        &settings,
    )?;
    let unbounded = walked(
        &PDF_DOCUMENTS,
        pdf_of_object_streams_decoded_again(streams),
        &Settings::unbounded(ObjectKind::Pdf),
    )?;
    let walked = bounded;

    assert!(
        !unbounded.named(Limit::RegeneratedReadingMemory)
            && walked.named(Limit::RegeneratedReadingMemory),
        "{:?}",
        walked.refusals
    );
    assert!(
        walked.most_held_at_once <= room + PDF_STREAM_DECODING_HELD_BYTES + WORKING_STATE_BYTES
            && walked.most_held_at_once + 16 * MEBIBYTE < unbounded.most_held_at_once,
        "{} bytes held at once within the allowance, {} without one, for {streams} object streams",
        walked.most_held_at_once,
        unbounded.most_held_at_once
    );
    Ok(())
}

const LARGE_STRING_BYTES: usize = 16 * MEBIBYTE;
const EVERY_CIPHER: [Handler; 3] = [
    Handler::Rc4OfRevision3,
    Handler::AesOfRevision4,
    Handler::AesOfRevision6,
];

#[test]
fn an_encrypted_pdfs_script_is_deciphered_in_pieces_and_never_held_whole() -> Outcome {
    let script = vec![b'x'; LARGE_STRING_BYTES];
    for handler in EVERY_CIPHER {
        for part in [Part::Script(&script), Part::LiteralScript(&script)] {
            let pdf = encrypted_pdf(handler, b"", &[part]);

            let walked = walked(&PDF_DOCUMENTS, pdf, &Settings::unbounded(ObjectKind::Pdf))?;

            assert_eq!(walked.parts, 1, "{handler:?}");
            assert!(
                walked.most_held_at_once <= WORKING_STATE_BYTES + 256 * KIBIBYTE,
                "{handler:?}: {} bytes held at once for a script of {LARGE_STRING_BYTES}",
                walked.most_held_at_once
            );
        }
    }
    Ok(())
}

fn with_each(pdf: &[u8], sought: &str, replacement: &str) -> Vec<u8> {
    let sought = sought.as_bytes();
    let mut rewritten = Vec::new();
    let mut left = pdf;
    while let Some((first, rest)) = left.split_first() {
        if let Some(after) = left.strip_prefix(sought) {
            rewritten.extend_from_slice(replacement.as_bytes());
            left = after;
        } else {
            rewritten.push(*first);
            left = rest;
        }
    }
    rewritten
}

fn with_after_the_string_of(
    pdf: &[u8],
    key: &[u8],
    added: &[u8],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let key_at = pdf
        .windows(key.len())
        .position(|window| window == key)
        .ok_or("the handler has the key")?;
    let (before, string) = pdf.split_at(key_at);
    let close = string
        .iter()
        .position(|byte| *byte == b'>')
        .ok_or("the string closes")?;
    let (string, after) = string.split_at(close);
    Ok([before, string, added, after].concat())
}

fn encrypted_pdf_of_one_flate_stream(
    handler: Handler,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(b"deciphered before it is inflated")?;
    Ok(encrypted_pdf(
        handler,
        b"",
        &[Part::Stream {
            dictionary: "/Filter /FlateDecode",
            data: &encoder.finish()?,
        }],
    ))
}

#[test]
fn a_security_handlers_strings_and_names_are_never_held_whole() -> Outcome {
    let long = 4 * MEBIBYTE;
    let zeros = "00".repeat(long);
    let name = "N".repeat(long);
    let strings_lengthened =
        |handler, keys: &[&[u8]]| -> Result<Vec<u8>, Box<dyn std::error::Error>> {
            let mut pdf = encrypted_pdf_of_one_flate_stream(handler)?;
            for key in keys {
                pdf = with_after_the_string_of(&pdf, key, zeros.as_bytes())?;
            }
            Ok(pdf)
        };
    let names_lengthened = with_each(
        &with_each(
            &encrypted_pdf_of_one_flate_stream(Handler::AesOfRevision4)?,
            "StdCF",
            &name,
        ),
        "/AESV2",
        &format!("/AESV2{name}"),
    );
    for (case, pdf, opens) in [
        ("names", names_lengthened, true),
        (
            "hashes of revision 3",
            strings_lengthened(Handler::Rc4OfRevision3, &[b"/O <", b"/U <"])?,
            true,
        ),
        (
            "hashes and the owner's wrapped key of revision 6",
            strings_lengthened(Handler::AesOfRevision6, &[b"/O <", b"/U <", b"/OE <"])?,
            true,
        ),
        (
            "the user's wrapped key of revision 6",
            strings_lengthened(Handler::AesOfRevision6, &[b"/UE <"])?,
            false,
        ),
    ] {
        let walked = walked(&PDF_DOCUMENTS, pdf, &Settings::unbounded(ObjectKind::Pdf))?;

        assert_eq!(walked.kept_parts, usize::from(opens), "{case}");
        assert!(
            walked.most_held_at_once <= WORKING_STATE_BYTES + 256 * KIBIBYTE,
            "{case}: {} bytes held at once for values of {long}",
            walked.most_held_at_once
        );
    }
    Ok(())
}

#[test]
fn finding_a_security_handlers_filter_name_takes_work_in_proportion_to_its_length() -> Outcome {
    let work_of = |length: usize| -> Result<u64, Box<dyn std::error::Error>> {
        let name = format!("{}B", "A".repeat(length));
        let pdf = with_each(
            &with_each(
                &encrypted_pdf_of_one_flate_stream(Handler::AesOfRevision4)?,
                "/CF << ",
                &format!("/CF << /{} ", "A".repeat(3 * length)),
            ),
            "StdCF",
            &name,
        );
        let walked = walked(&PDF_DOCUMENTS, pdf, &Settings::unbounded(ObjectKind::Pdf))?;
        assert_eq!(walked.kept_parts, 1, "a name of {length} bytes is found");
        Ok(walked.work_spent)
    };

    let mut work = work_of(4 * KIBIBYTE)?;
    for length in [8 * KIBIBYTE, 16 * KIBIBYTE, 32 * KIBIBYTE, 64 * KIBIBYTE] {
        let doubled = work_of(length)?;
        assert!(
            doubled <= work.saturating_mul(2),
            "{doubled} work units for a name of {length} bytes, {work} for one half as long"
        );
        work = doubled;
    }
    Ok(())
}

fn hexadecimal(bytes: &[u8]) -> Vec<u8> {
    let mut digits: Vec<u8> = bytes
        .iter()
        .flat_map(|byte| format!("{byte:02X}").into_bytes())
        .collect();
    digits.push(b'>');
    digits
}

#[test]
fn finding_an_objects_scripts_takes_work_in_proportion_to_the_object() -> Outcome {
    const ROUNDED_BY_AT_MOST_ONE_PART_IN: u64 = 50;
    for (shape, repeated) in [
        ("names with no script", "/JavaScript "),
        ("literal strings that never close", "/JavaScript/JS("),
        ("hexadecimal strings that never close", "/JavaScript/JS<41 "),
        ("names on one line of comment", "/JavaScript/JS%"),
        ("references on one line of comment", "/Contents %"),
    ] {
        let work_of = |times: usize| -> Result<u64, Box<dyn std::error::Error>> {
            let object = repeated.repeat(times);
            let pdf = format!(
                "%PDF-1.5\n1 0 obj\n<</S/JavaScript {object}\n1 0 R>>\nendobj\ntrailer\n<</Root 1 0 R>>\n%%EOF\n"
            );
            Ok(walked(
                &PDF_DOCUMENTS,
                pdf.into_bytes(),
                &Settings::unbounded(ObjectKind::Pdf),
            )?
            .work_spent)
        };
        let mut work = work_of(4_000)?;
        for times in [8_000, 16_000, 32_000] {
            let doubled = work_of(times)?;
            assert!(
                doubled <= 2 * work + work / ROUNDED_BY_AT_MOST_ONE_PART_IN,
                "{shape}: {doubled} work units for {times}, {work} for half as many"
            );
            work = doubled;
        }
    }
    Ok(())
}

#[test]
fn an_encrypted_pdfs_object_streams_are_deciphered_again_without_a_buffer_of_their_own() -> Outcome
{
    const LESS_THAN_ANOTHER_BUFFER: usize = 16 * KIBIBYTE;
    let mut through_every_filter = b"1 0 <<>>".to_vec();
    for _ in 0..62 {
        through_every_filter = run_length_encoded(&through_every_filter);
    }
    let mut filling_every_buffer = b"1 0 <<>>".to_vec();
    filling_every_buffer.resize(MEBIBYTE, b' ');
    let layout = "/Type/ObjStm/N 1/First 4/Filter";
    for (count, dictionary, data, measured) in [
        (
            2_000,
            format!("{layout}[/AHx{}/JPXDecode]", "/RL".repeat(62)),
            hexadecimal(&through_every_filter),
            5_582_867,
        ),
        (
            3,
            format!("{layout}[/AHx/JPXDecode]"),
            hexadecimal(&filling_every_buffer),
            517_272,
        ),
    ] {
        for handler in EVERY_CIPHER {
            let streams: Vec<Part<'_>> = (0..count)
                .map(|_| Part::Stream {
                    dictionary: &dictionary,
                    data: &data,
                })
                .collect();
            let settings = Settings {
                regenerated_reading: BoundedMemory::bounded_by(Some(u64::try_from(MEBIBYTE)?)),
                ..Settings::unbounded(ObjectKind::Pdf)
            };

            let walked = walked(
                &PDF_DOCUMENTS,
                encrypted_pdf(handler, b"", &streams),
                &settings,
            )?;

            assert!(
                walked.most_held_at_once <= measured + LESS_THAN_ANOTHER_BUFFER,
                "{handler:?}, {count} streams: {} bytes held at once, {measured} measured",
                walked.most_held_at_once
            );
        }
    }
    Ok(())
}

const VBA_CHUNK_BYTES: usize = 4096;
const VBA_LITERALS_PER_FLAG_BYTE: usize = 8;
const VBA_COMPRESSED_CHUNK: u16 = 0b1011 << 12;
const VBA_MODULE_SOURCE: &[u8] = b"Attribute VB_Name = \"M\"\r\nSub AutoOpen()\r\nEnd Sub\r\n";
const SECTOR_BYTES: usize = 512;
const ENTRIES_PER_DIRECTORY_SECTOR: usize = 4;
const STORAGE: u8 = 1;
const STREAM: u8 = 2;
const ROOT: u8 = 5;

fn vba_compressed(source: &[u8]) -> Vec<u8> {
    let mut container = vec![1u8];
    for chunk in source.chunks(VBA_CHUNK_BYTES) {
        let mut body = Vec::new();
        for literals in chunk.chunks(VBA_LITERALS_PER_FLAG_BYTE) {
            body.push(0);
            body.extend_from_slice(literals);
        }
        let size_less_three = u16::try_from(body.len() - 1).unwrap_or(u16::MAX);
        container.extend_from_slice(&(VBA_COMPRESSED_CHUNK | size_less_three).to_le_bytes());
        container.extend_from_slice(&body);
    }
    container
}

fn vba_record(into: &mut Vec<u8>, id: u16, data: &[u8]) {
    into.extend_from_slice(&id.to_le_bytes());
    into.extend_from_slice(&u32::try_from(data.len()).unwrap_or(u32::MAX).to_le_bytes());
    into.extend_from_slice(data);
}

fn dir_stream_of_modules(modules: &[String]) -> Vec<u8> {
    let mut records = Vec::new();
    vba_record(&mut records, 0x0001, &1u32.to_le_bytes());
    vba_record(&mut records, 0x0002, &0x409u32.to_le_bytes());
    vba_record(&mut records, 0x0014, &0x409u32.to_le_bytes());
    vba_record(&mut records, 0x0003, &1252u16.to_le_bytes());
    vba_record(&mut records, 0x0004, b"VBAProject");
    vba_record(&mut records, 0x0005, b"");
    vba_record(&mut records, 0x0040, b"");
    vba_record(&mut records, 0x0006, b"");
    vba_record(&mut records, 0x003d, b"");
    vba_record(&mut records, 0x0007, &0u32.to_le_bytes());
    vba_record(&mut records, 0x0008, &0u32.to_le_bytes());
    vba_record(&mut records, 0x0009, &0x5c1a_3d2bu32.to_le_bytes());
    records.extend_from_slice(&0x0012u16.to_le_bytes());
    let count = u16::try_from(modules.len()).unwrap_or(u16::MAX);
    vba_record(&mut records, 0x000f, &count.to_le_bytes());
    vba_record(&mut records, 0x0013, &0xffffu16.to_le_bytes());
    for module in modules {
        let unicode: Vec<u8> = module.encode_utf16().flat_map(u16::to_le_bytes).collect();
        vba_record(&mut records, 0x0019, module.as_bytes());
        vba_record(&mut records, 0x0047, &unicode);
        vba_record(&mut records, 0x001a, module.as_bytes());
        vba_record(&mut records, 0x0032, &unicode);
        vba_record(&mut records, 0x001c, b"");
        vba_record(&mut records, 0x0048, b"");
        vba_record(&mut records, 0x0031, &0u32.to_le_bytes());
        vba_record(&mut records, 0x001e, &0u32.to_le_bytes());
        vba_record(&mut records, 0x002c, &0xffffu16.to_le_bytes());
        vba_record(&mut records, 0x0021, b"");
        vba_record(&mut records, 0x002b, b"");
    }
    vba_record(&mut records, 0x0010, b"");
    records
}

struct Ole2Entry {
    name: String,
    kind: u8,
    right: u32,
    child: u32,
    contents: Vec<u8>,
}

fn directory_entry_of(
    entry: &Ole2Entry,
    start: u32,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut bytes = vec![0u8; 128];
    let name: Vec<u8> = entry
        .name
        .encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect();
    put(&mut bytes, 0, &name)?;
    put(&mut bytes, 64, &u16::try_from(name.len())?.to_le_bytes())?;
    put(&mut bytes, 66, &[entry.kind, 1])?;
    put(&mut bytes, 68, &NO_ENTRY.to_le_bytes())?;
    put(&mut bytes, 72, &entry.right.to_le_bytes())?;
    put(&mut bytes, 76, &entry.child.to_le_bytes())?;
    put(&mut bytes, 116, &start.to_le_bytes())?;
    put(
        &mut bytes,
        120,
        &u64::try_from(entry.contents.len())?.to_le_bytes(),
    )?;
    Ok(bytes)
}

fn vba_project_entries(modules: usize) -> Result<Vec<Ole2Entry>, Box<dyn std::error::Error>> {
    let names: Vec<String> = (0..modules)
        .map(|module| format!("Module{module}"))
        .collect();
    let mut entries = vec![
        Ole2Entry {
            name: "Root Entry".to_owned(),
            kind: ROOT,
            right: NO_ENTRY,
            child: 1,
            contents: Vec::new(),
        },
        Ole2Entry {
            name: "VBA".to_owned(),
            kind: STORAGE,
            right: NO_ENTRY,
            child: 2,
            contents: Vec::new(),
        },
        Ole2Entry {
            name: "_VBA_PROJECT".to_owned(),
            kind: STREAM,
            right: 3,
            child: NO_ENTRY,
            contents: vec![0xcc, 0x61, 0xff, 0xff, 0x00, 0x00, 0x00],
        },
        Ole2Entry {
            name: "dir".to_owned(),
            kind: STREAM,
            right: 4,
            child: NO_ENTRY,
            contents: vba_compressed(&dir_stream_of_modules(&names)),
        },
    ];
    for (number, name) in names.iter().enumerate() {
        let next = u32::try_from(entries.len() + 1)?;
        entries.push(Ole2Entry {
            name: name.clone(),
            kind: STREAM,
            right: if number + 1 == modules {
                NO_ENTRY
            } else {
                next
            },
            child: NO_ENTRY,
            contents: vba_compressed(VBA_MODULE_SOURCE),
        });
    }
    Ok(entries)
}

fn vba_document_of_many_modules_with_a_mini_sector_of_two_bytes(
    modules: usize,
    length: usize,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let entries = vba_project_entries(modules)?;
    let directory_sectors = entries.len().div_ceil(ENTRIES_PER_DIRECTORY_SECTOR);
    let mut fat: Vec<u32> = vec![FAT_SECTOR];
    for sector in 1..directory_sectors {
        fat.push(u32::try_from(sector + 1)?);
    }
    fat.push(END_OF_CHAIN);
    let mut stream_sectors = Vec::new();
    let mut starts = Vec::new();
    for entry in &entries {
        if entry.kind != STREAM {
            starts.push(END_OF_CHAIN);
            continue;
        }
        starts.push(u32::try_from(fat.len())?);
        let sectors = entry.contents.len().div_ceil(SECTOR_BYTES);
        for _ in 1..sectors {
            fat.push(u32::try_from(fat.len() + 1)?);
        }
        fat.push(END_OF_CHAIN);
        let mut padded = entry.contents.clone();
        padded.resize(sectors * SECTOR_BYTES, 0);
        stream_sectors.extend_from_slice(&padded);
    }
    if fat.len() > SECTOR_BYTES / 4 {
        return Err("the document fits one FAT sector".into());
    }
    fat.resize(SECTOR_BYTES / 4, FREE_SECTOR);
    let mut document = Vec::with_capacity(length);
    document.resize(SECTOR_BYTES, 0);
    put(&mut document, 0, &OLE2_SIGNATURE)?;
    put(&mut document, 24, &0x003e_u16.to_le_bytes())?;
    put(&mut document, 26, &3_u16.to_le_bytes())?;
    put(&mut document, 28, &0xfffe_u16.to_le_bytes())?;
    put(&mut document, 30, &9_u16.to_le_bytes())?;
    put(&mut document, 32, &1_u16.to_le_bytes())?;
    put(&mut document, 44, &1u32.to_le_bytes())?;
    put(&mut document, 48, &1u32.to_le_bytes())?;
    put(&mut document, 56, &0u32.to_le_bytes())?;
    put(&mut document, 60, &END_OF_CHAIN.to_le_bytes())?;
    put(&mut document, 68, &END_OF_CHAIN.to_le_bytes())?;
    for slot in 0..109usize {
        let sector = if slot == 0 { 0 } else { FREE_SECTOR };
        put(&mut document, 76 + slot * 4, &sector.to_le_bytes())?;
    }
    document.extend(fat.iter().flat_map(|entry| entry.to_le_bytes()));
    for (entry, start) in entries.iter().zip(&starts) {
        document.extend_from_slice(&directory_entry_of(entry, *start)?);
    }
    for _ in entries.len()..directory_sectors * ENTRIES_PER_DIRECTORY_SECTOR {
        let mut unused = vec![0u8; 128];
        for at in [68, 72, 76] {
            put(&mut unused, at, &NO_ENTRY.to_le_bytes())?;
        }
        document.extend_from_slice(&unused);
    }
    document.extend_from_slice(&stream_sectors);
    document.resize(length, 0);
    Ok(document)
}

fn walked_unbounded(file: Vec<u8>) -> Result<Walked, Box<dyn std::error::Error>> {
    walked(
        &OLE2_DOCUMENTS,
        file,
        &Settings::unbounded(ObjectKind::Ole2),
    )
}

#[test]
fn a_vba_project_of_many_modules_holds_their_streams_within_the_regenerated_reading_memory()
-> Outcome {
    let modules = 30;
    let length = 2 * MEBIBYTE;
    let reading_memory = MEBIBYTE;
    let file = vba_document_of_many_modules_with_a_mini_sector_of_two_bytes(modules, length)?;
    let settings = Settings {
        regenerated_reading: BoundedMemory::bounded_by(Some(u64::try_from(reading_memory)?)),
        ..Settings::unbounded(ObjectKind::Ole2)
    };

    let walked = walked(&OLE2_DOCUMENTS, file.clone(), &settings)?;
    let unbounded = walked_unbounded(file)?;

    assert!(walked.refusals.is_empty(), "{:?}", walked.refusals);
    assert!(walked.views > 0);
    assert_eq!(
        (walked.outputs, walked.views),
        (unbounded.outputs, unbounded.views)
    );
    assert!(
        walked.most_held_at_once <= reading_memory + WORKING_STATE_BYTES,
        "{} bytes held at once reading a project of {modules} modules",
        walked.most_held_at_once
    );
    Ok(())
}

#[test]
fn a_vba_projects_dir_stream_takes_no_room_beside_the_records_it_holds() -> Outcome {
    let modules = 30;
    let names: Vec<String> = (0..modules)
        .map(|number| format!("Module{number}"))
        .collect();
    let file = vba_document_of_many_modules_with_a_mini_sector_of_two_bytes(modules, 2 * MEBIBYTE)?;
    let settings = Settings {
        room_to_produce: u64::try_from(dir_stream_of_modules(&names).len())?,
        ..Settings::unbounded(ObjectKind::Ole2)
    };

    let walked = walked(&OLE2_DOCUMENTS, file, &settings)?;

    assert!(walked.refusals.is_empty(), "{:?}", walked.refusals);
    assert!(walked.views > 0);
    Ok(())
}

const MINI_UNIT_BYTES: usize = 64;
const MINI_UNITS_PER_SECTOR: usize = SECTOR_BYTES / MINI_UNIT_BYTES;
const TABLE_ENTRIES_PER_SECTOR: usize = SECTOR_BYTES / 4;
const MOST_UNITS_FOR_A_MINI_SECTOR_READ_UNREMEMBERED: u64 = 8;

fn chained(
    into: &mut Vec<u32>,
    first: usize,
    count: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    for sector in first..first + count {
        let next = if sector + 1 == first + count {
            END_OF_CHAIN
        } else {
            u32::try_from(sector + 1)?
        };
        into.push(next);
    }
    Ok(())
}

fn ole2_of_streams_sharing_one_chain_in_the_mini_stream(
    streams: usize,
    mini_units: usize,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mini_fat_sectors = mini_units.div_ceil(TABLE_ENTRIES_PER_SECTOR);
    let mini_stream_sectors = mini_units.div_ceil(MINI_UNITS_PER_SECTOR);
    let other_sectors = 1 + mini_fat_sectors + mini_stream_sectors;
    let fat_sectors = (other_sectors + 1).div_ceil(TABLE_ENTRIES_PER_SECTOR - 1);
    if fat_sectors > 109 {
        return Err("the FAT fits the header".into());
    }
    let directory = fat_sectors;
    let first_mini_fat = directory + 1;
    let first_mini_stream = first_mini_fat + mini_fat_sectors;
    let mut fat = vec![FAT_SECTOR; fat_sectors];
    fat.push(END_OF_CHAIN);
    chained(&mut fat, first_mini_fat, mini_fat_sectors)?;
    chained(&mut fat, first_mini_stream, mini_stream_sectors)?;
    fat.resize(fat_sectors * TABLE_ENTRIES_PER_SECTOR, FREE_SECTOR);
    let mut mini_fat = Vec::new();
    chained(&mut mini_fat, 0, mini_units)?;
    mini_fat.resize(mini_fat_sectors * TABLE_ENTRIES_PER_SECTOR, FREE_SECTOR);

    let mut document = vec![0u8; SECTOR_BYTES];
    put(&mut document, 0, &OLE2_SIGNATURE)?;
    put(&mut document, 24, &0x003e_u16.to_le_bytes())?;
    put(&mut document, 26, &3_u16.to_le_bytes())?;
    put(&mut document, 28, &0xfffe_u16.to_le_bytes())?;
    put(&mut document, 30, &9_u16.to_le_bytes())?;
    put(&mut document, 32, &6_u16.to_le_bytes())?;
    put(
        &mut document,
        44,
        &u32::try_from(fat_sectors)?.to_le_bytes(),
    )?;
    put(&mut document, 48, &u32::try_from(directory)?.to_le_bytes())?;
    put(&mut document, 56, &0x1000_0000_u32.to_le_bytes())?;
    put(
        &mut document,
        60,
        &u32::try_from(first_mini_fat)?.to_le_bytes(),
    )?;
    put(
        &mut document,
        64,
        &u32::try_from(mini_fat_sectors)?.to_le_bytes(),
    )?;
    put(&mut document, 68, &END_OF_CHAIN.to_le_bytes())?;
    for slot in 0..109usize {
        let sector = if slot < fat_sectors {
            u32::try_from(slot)?
        } else {
            FREE_SECTOR
        };
        put(&mut document, 76 + slot * 4, &sector.to_le_bytes())?;
    }
    document.extend(fat.iter().flat_map(|entry| entry.to_le_bytes()));
    let root = Ole2Entry {
        name: "Root Entry".to_owned(),
        kind: ROOT,
        right: NO_ENTRY,
        child: 1,
        contents: vec![0; mini_stream_sectors * SECTOR_BYTES],
    };
    if streams >= ENTRIES_PER_DIRECTORY_SECTOR {
        return Err("the streams fit one directory sector".into());
    }
    document.extend_from_slice(&directory_entry_of(
        &root,
        u32::try_from(first_mini_stream)?,
    )?);
    for number in 1..=streams {
        let stream = Ole2Entry {
            name: format!("Data{number}"),
            kind: STREAM,
            right: if number == streams {
                NO_ENTRY
            } else {
                u32::try_from(number + 1)?
            },
            child: NO_ENTRY,
            contents: vec![0; mini_units * MINI_UNIT_BYTES],
        };
        document.extend_from_slice(&directory_entry_of(&stream, 0)?);
    }
    for _ in streams + 1..ENTRIES_PER_DIRECTORY_SECTOR {
        let mut unused = vec![0u8; 128];
        for at in [68, 72, 76] {
            put(&mut unused, at, &NO_ENTRY.to_le_bytes())?;
        }
        document.extend_from_slice(&unused);
    }
    document.extend(mini_fat.iter().flat_map(|entry| entry.to_le_bytes()));
    document.resize(document.len() + mini_stream_sectors * SECTOR_BYTES, 0x5a);
    Ok(document)
}

#[test]
fn an_ole2_stream_whose_chains_do_not_fit_the_regenerated_reading_memory_is_read_in_linear_work()
-> Outcome {
    for mini_units in [16 * KIBIBYTE, 64 * KIBIBYTE] {
        work_reading_a_stream_of_unremembered_chains_is_linear(mini_units)?;
    }
    Ok(())
}

fn work_reading_a_stream_of_unremembered_chains_is_linear(mini_units: usize) -> Outcome {
    let file = ole2_of_streams_sharing_one_chain_in_the_mini_stream(1, mini_units)?;
    let remembered = walked(
        &OLE2_DOCUMENTS,
        file.clone(),
        &Settings::unbounded(ObjectKind::Ole2),
    )?;

    for reading_memory in [24 * KIBIBYTE, 40 * KIBIBYTE, 64 * KIBIBYTE] {
        let settings = Settings {
            regenerated_reading: BoundedMemory::bounded_by(Some(u64::try_from(reading_memory)?)),
            ..Settings::unbounded(ObjectKind::Ole2)
        };
        let walked = walked(&OLE2_DOCUMENTS, file.clone(), &settings)?;

        assert_eq!(walked.outputs, remembered.outputs, "{:?}", walked.refusals);
        assert!(
            walked.work_spent
                <= MOST_UNITS_FOR_A_MINI_SECTOR_READ_UNREMEMBERED * u64::try_from(mini_units)?,
            "{} units for {mini_units} mini sectors within {reading_memory} bytes",
            walked.work_spent
        );
    }
    Ok(())
}

const LEDGER_STEP: u64 = 64;
const MOST_HELD_FOR_ONE_MORE_STREAM: u64 = 512;

fn least_ledger_scanning_every_stream(streams: usize) -> Result<u64, Box<dyn std::error::Error>> {
    let file = ole2_of_streams_sharing_one_chain_in_the_mini_stream(streams, 16 * KIBIBYTE)?;
    let mut ledger = LEDGER_STEP;
    loop {
        let settings = Settings {
            regenerated_reading: BoundedMemory::bounded_by(Some(ledger)),
            ..Settings::unbounded(ObjectKind::Ole2)
        };
        let walked = walked(&OLE2_DOCUMENTS, file.clone(), &settings)?;
        if walked.outputs == streams && walked.refusals.is_empty() {
            return Ok(ledger);
        }
        ledger += LEDGER_STEP;
    }
}

#[test]
fn an_ole2_documents_caches_yield_the_regenerated_reading_memory_to_the_streams_it_scans() -> Outcome
{
    let one_stream = least_ledger_scanning_every_stream(1)?;
    let two_streams = least_ledger_scanning_every_stream(2)?;

    assert!(
        two_streams <= one_stream + MOST_HELD_FOR_ONE_MORE_STREAM,
        "one stream is scanned within {one_stream} bytes, two within {two_streams}"
    );
    Ok(())
}

fn mail_line_typing() -> Result<TypeMagic<'static>, Box<dyn std::error::Error>> {
    let mut builder = ImageBuilder::new();
    for line_start in [b"To: ".as_slice(), b"Subject: "] {
        builder.add_type_magic(MagicTable::Files, 0, line_start, ObjectKind::Mail);
    }
    let compiled: &'static [u8] = Box::leak(builder.finish()?.into_boxed_slice());
    let image: &'static Image<'static> = Box::leak(Box::new(Image::open(compiled)?));
    Ok(image.type_magic()?.ok_or("the image types mail")?)
}

#[test]
fn a_message_of_many_typed_bounces_holds_them_within_the_regenerated_reading_memory() -> Outcome {
    let length = 2 * MEBIBYTE;
    let reading_memory = MEBIBYTE;
    let mut file = Vec::with_capacity(length);
    file.extend_from_slice(b"From: a@b.c\nSubject: g\n\n");
    filled_up_to(
        &mut file,
        length,
        b"To: someone\nContent-Type: application/x\n\nbody\n",
    );
    let settings = Settings {
        regenerated_reading: BoundedMemory::bounded_by(Some(u64::try_from(reading_memory)?)),
        type_magic: Some(mail_line_typing()?),
        ..Settings::unbounded(ObjectKind::Mail)
    };

    let walked = walked(&MAIL_MESSAGES, file, &settings)?;

    assert!(walked.outputs > 0);
    assert!(
        walked.named(Limit::RegeneratedReadingMemory),
        "{:?}",
        walked.refusals
    );
    assert!(
        walked.most_held_at_once <= reading_memory + WORKING_STATE_BYTES,
        "{} bytes held at once walking a message of {} outputs",
        walked.most_held_at_once,
        walked.outputs
    );
    Ok(())
}

fn message_of_parts_named(names: &[usize]) -> Vec<u8> {
    let mut file = b"From: a@b.c\nContent-Type: multipart/mixed; boundary=b\n\n".to_vec();
    for name in names {
        file.extend_from_slice(b"--b\nContent-Type: application/x;\n name=\"");
        for _ in 0..name.div_ceil(500) {
            file.extend(std::iter::repeat_n(b'n', 499));
            file.extend_from_slice(b"\n ");
        }
        file.extend_from_slice(b"\"\nContent-Transfer-Encoding: base64\n\nQUJD\n");
    }
    file.extend_from_slice(b"--b--\n");
    file
}

#[test]
fn a_parts_long_header_is_held_within_the_regenerated_reading_memory() -> Outcome {
    const READING_MEMORY: usize = 4 * MEBIBYTE;
    const HELD_WITHOUT_ROOM_ASKED_FOR: usize = 2 * MEBIBYTE;
    let settings = Settings {
        regenerated_reading: BoundedMemory::bounded_by(Some(u64::try_from(READING_MEMORY)?)),
        ..Settings::unbounded(ObjectKind::Mail)
    };

    let walked = walked(
        &MAIL_MESSAGES,
        message_of_parts_named(&[5, 8 * MEBIBYTE, 5]),
        &settings,
    )?;

    assert_eq!((walked.parts, walked.names), (3, 2));
    assert!(
        walked.named(Limit::RegeneratedReadingMemory),
        "{:?}",
        walked.refusals
    );
    assert!(
        walked.most_held_at_once
            <= READING_MEMORY + HELD_WITHOUT_ROOM_ASKED_FOR + WORKING_STATE_BYTES,
        "{} bytes held at once",
        walked.most_held_at_once
    );
    Ok(())
}

fn distinct_parameters_of_no_media_type(bytes: usize, starting_at: usize) -> Vec<u8> {
    let mut header = b"Content-Type: 1/2;".to_vec();
    for number in starting_at..starting_at + bytes.div_ceil(12) {
        header.extend_from_slice(if number % 60 == 0 { b"\n " } else { b" " });
        header.extend_from_slice(format!("id={number:08}").as_bytes());
    }
    header.push(b'\n');
    header
}

fn a_part_of_headers(headers: usize, first: usize, each: usize, ending: &[u8]) -> Vec<u8> {
    let mut part = b"--b\n".to_vec();
    for header in 0..headers {
        part.extend(distinct_parameters_of_no_media_type(
            each,
            (first + header) * each,
        ));
    }
    part.extend_from_slice(ending);
    part
}

const A_PART_IN_BASE64: &[u8] = b"Content-Transfer-Encoding: base64\n\nQUJD\n";
const A_PART_OF_TEXT: &[u8] = b"Content-Type: text/plain\n\nwords\n";

fn message_of_parts(subtype: &str, parts: &[Vec<u8>]) -> Vec<u8> {
    let mut file =
        format!("From: a@b.c\nContent-Type: multipart/{subtype}; boundary=b\n\n").into_bytes();
    file.extend(parts.concat());
    file.extend_from_slice(b"--b--\n");
    file
}

#[test]
fn what_headers_of_a_mail_state_is_held_within_the_regenerated_reading_memory() -> Outcome {
    const READING_MEMORY: usize = 4 * MEBIBYTE;
    const HELD_WHILE_A_HEADER_IS_READ_WITHOUT_ROOM: usize = 3 * MEBIBYTE;
    const EACH: usize = 200 * KIBIBYTE;
    const SMALLER: usize = 50 * KIBIBYTE;
    let kept_apart: Vec<Vec<u8>> = (0..160)
        .map(|part| a_part_of_headers(1, part, SMALLER, A_PART_IN_BASE64))
        .collect();
    let mut inside = b"From: a@b.c\nContent-Type: message/rfc822\n\nFrom: a@b.c\n".to_vec();
    for header in 0..40 {
        inside.extend(distinct_parameters_of_no_media_type(EACH, header * EACH));
    }
    inside.extend_from_slice(A_PART_IN_BASE64);
    let mut in_a_mailbox = b"From x\nFrom: a@b.c\n".to_vec();
    for header in 0..40 {
        in_a_mailbox.extend(distinct_parameters_of_no_media_type(EACH, header * EACH));
    }
    in_a_mailbox.extend_from_slice(A_PART_IN_BASE64);
    let messages = [
        (
            "many headers of one part",
            message_of_parts("mixed", &[a_part_of_headers(40, 0, EACH, A_PART_IN_BASE64)]),
        ),
        (
            "headers of parts kept until each is read",
            message_of_parts("related", &kept_apart),
        ),
        (
            "headers of a part read once more as the root",
            message_of_parts("related", &[a_part_of_headers(40, 0, EACH, A_PART_OF_TEXT)]),
        ),
        ("headers of a message in a message", inside),
        ("headers of a message in a mailbox", in_a_mailbox),
    ];

    for (its_case, file) in messages {
        let walked = walked(
            &MAIL_MESSAGES,
            file,
            &Settings {
                regenerated_reading: BoundedMemory::bounded_by(Some(u64::try_from(
                    READING_MEMORY,
                )?)),
                ..Settings::unbounded(ObjectKind::Mail)
            },
        )?;

        assert!(walked.outputs > 0, "{its_case}");
        assert!(
            walked.named(Limit::RegeneratedReadingMemory),
            "{its_case}: {:?}",
            walked.refusals
        );
        assert!(
            walked.most_held_at_once
                <= READING_MEMORY + HELD_WHILE_A_HEADER_IS_READ_WITHOUT_ROOM + WORKING_STATE_BYTES,
            "{its_case}: {} bytes held at once",
            walked.most_held_at_once
        );
    }
    Ok(())
}

#[test]
fn a_root_part_whose_headers_have_room_only_once_names_the_limit() -> Outcome {
    let named_with = |headers: usize| -> Result<bool, Box<dyn std::error::Error>> {
        let root = a_part_of_headers(headers, 0, 190 * KIBIBYTE, A_PART_OF_TEXT);
        let walked = walked(
            &MAIL_MESSAGES,
            message_of_parts("related", &[root]),
            &Settings {
                regenerated_reading: BoundedMemory::bounded_by(Some(u64::try_from(4 * MEBIBYTE)?)),
                ..Settings::unbounded(ObjectKind::Mail)
            },
        )?;
        Ok(walked.named(Limit::RegeneratedReadingMemory))
    };

    assert!(!named_with(1)?);
    assert!(named_with(2)?);
    Ok(())
}

#[test]
fn a_parts_long_header_cut_short_names_the_limit_where_no_name_is_tested() -> Outcome {
    let settings = Settings {
        regenerated_reading: BoundedMemory::bounded_by(Some(u64::try_from(4 * MEBIBYTE)?)),
        names_of_mail_parts: NamesOfMailParts::NotTested,
        ..Settings::unbounded(ObjectKind::Mail)
    };

    let walked = walked(
        &MAIL_MESSAGES,
        message_of_parts_named(&[5, 8 * MEBIBYTE, 5]),
        &settings,
    )?;

    assert_eq!(walked.parts, 3);
    assert!(
        walked.named(Limit::RegeneratedReadingMemory),
        "{:?}",
        walked.refusals
    );
    Ok(())
}

#[test]
fn names_give_way_to_what_a_parts_header_states_where_that_makes_the_room() -> Outcome {
    const READING_MEMORY: usize = 8 * MEBIBYTE;
    let mut names = [100 * KIBIBYTE; 84];
    names[83] = 250 * KIBIBYTE;
    let file = message_of_parts_named(&names);

    let walked = walked(
        &MAIL_MESSAGES,
        file,
        &Settings {
            regenerated_reading: BoundedMemory::bounded_by(Some(u64::try_from(READING_MEMORY)?)),
            ..Settings::unbounded(ObjectKind::Mail)
        },
    )?;

    assert_eq!((walked.parts, walked.names), (names.len(), 0));
    assert!(
        walked.named(Limit::RegeneratedReadingMemory),
        "{:?}",
        walked.refusals
    );
    Ok(())
}

#[test]
fn names_of_a_messages_parts_leave_the_parts_the_room_they_need() -> Outcome {
    const NAME: usize = 1000;
    const READING_MEMORY: usize = 256 * KIBIBYTE;
    const PARTS: usize = 1000;
    let file = message_of_parts_named(&[NAME; PARTS]);
    let within = |names_of_mail_parts| -> Result<Settings, Box<dyn std::error::Error>> {
        Ok(Settings {
            regenerated_reading: BoundedMemory::bounded_by(Some(u64::try_from(READING_MEMORY)?)),
            names_of_mail_parts,
            ..Settings::unbounded(ObjectKind::Mail)
        })
    };

    let not_tested = walked(
        &MAIL_MESSAGES,
        file.clone(),
        &within(NamesOfMailParts::NotTested)?,
    )?;
    let tested = walked(&MAIL_MESSAGES, file, &within(NamesOfMailParts::Tested)?)?;

    assert_eq!((not_tested.parts, not_tested.names), (PARTS, 0));
    assert!(!not_tested.named(Limit::RegeneratedReadingMemory));
    assert_eq!(tested.parts, PARTS);
    assert!(tested.names < PARTS);
    assert!(
        tested.named(Limit::RegeneratedReadingMemory),
        "{:?}",
        tested.refusals
    );
    assert!(
        tested.most_held_at_once <= READING_MEMORY + WORKING_STATE_BYTES,
        "{} bytes held at once",
        tested.most_held_at_once
    );
    Ok(())
}

#[test]
fn a_name_held_for_a_part_is_charged_for_its_length() -> Outcome {
    let work_beyond_the_names_not_tested =
        |length: usize| -> Result<u64, Box<dyn std::error::Error>> {
            let file = message_of_parts_named(&[length; 50]);
            let spent = |names_of_mail_parts| {
                walked(
                    &MAIL_MESSAGES,
                    file.clone(),
                    &Settings {
                        names_of_mail_parts,
                        ..Settings::unbounded(ObjectKind::Mail)
                    },
                )
                .map(|walked| walked.work_spent)
            };
            Ok(
                spent(NamesOfMailParts::Tested)?
                    .saturating_sub(spent(NamesOfMailParts::NotTested)?),
            )
        };

    let short = work_beyond_the_names_not_tested(5_000)?;
    let long = work_beyond_the_names_not_tested(50_000)?;

    assert!(short > 0);
    assert!(
        long > 9 * short,
        "{long} for ten times the names of {short}"
    );
    Ok(())
}

fn names_give_way_whatever_the_room(file: &[u8], settings: impl Fn() -> Settings) -> Outcome {
    let within = |memory: Option<usize>, names_of_mail_parts| {
        walked(
            &MAIL_MESSAGES,
            file.to_vec(),
            &Settings {
                regenerated_reading: BoundedMemory::bounded_by(
                    memory.map(u64::try_from).transpose()?,
                ),
                names_of_mail_parts,
                ..settings()
            },
        )
    };
    let parts_and_texts = |walked: &Walked| (walked.parts, walked.texts_read_as_pages);
    let every_name = within(None, NamesOfMailParts::Tested)?.names;
    let whole = within(None, NamesOfMailParts::NotTested)?;
    let mut only_the_names_were_left_out = false;
    for memory in (0..64 * KIBIBYTE).step_by(128) {
        let without_names = within(Some(memory), NamesOfMailParts::NotTested)?;
        let with_names = within(Some(memory), NamesOfMailParts::Tested)?;
        assert_eq!(
            parts_and_texts(&with_names),
            parts_and_texts(&without_names),
            "within {memory} bytes"
        );
        if parts_and_texts(&without_names) != parts_and_texts(&whole) {
            assert!(
                without_names.named(Limit::RegeneratedReadingMemory),
                "within {memory} bytes"
            );
        }
        if with_names.names < every_name {
            only_the_names_were_left_out |=
                parts_and_texts(&without_names) == parts_and_texts(&whole);
            assert!(
                with_names.named(Limit::RegeneratedReadingMemory),
                "{} names within {memory} bytes",
                with_names.names
            );
        }
    }
    assert!(only_the_names_were_left_out);
    Ok(())
}

#[test]
fn names_left_out_for_the_room_of_the_parts_name_the_limit_whatever_the_room() -> Outcome {
    names_give_way_whatever_the_room(&message_of_parts_named(&[500; 60]), || {
        Settings::unbounded(ObjectKind::Mail)
    })
}

fn message_of_named_parts_before(count: usize, part: &str) -> Vec<u8> {
    let mut file = message_of_parts_named(&[1500; 20]);
    file.truncate(file.len() - b"--b--\n".len());
    file.extend_from_slice(part.repeat(count).as_bytes());
    file.extend_from_slice(b"--b--\n");
    file
}

#[test]
fn names_give_way_to_what_is_scanned_after_the_parts() -> Outcome {
    let mut mailbox = b"From a@b.c Thu Jan  1 00:00:00 1970\n".to_vec();
    mailbox.extend_from_slice(&message_of_parts_named(&[1500; 20]));
    mailbox.extend_from_slice(
        &b"\nFrom a@b.c Thu Jan  1 00:00:00 1970\nFrom: a@b.c\nSubject: g\n\nwords\n".repeat(200),
    );
    names_give_way_whatever_the_room(&mailbox, || Settings::unbounded(ObjectKind::Mail))
}

#[test]
fn names_give_way_to_the_text_of_a_message() -> Outcome {
    let related = b"--b\nContent-Type: multipart/related; boundary=c\n\n--c\nContent-Type: text/plain\n\nwords\n--c--\n";
    let mut file = message_of_parts_named(&[1500; 20]);
    file.truncate(file.len() - b"--b--\n".len());
    file.extend_from_slice(&related.repeat(60));
    file.extend_from_slice(b"--b--\n");
    let start = b"From: a@b.c\nContent-Type: multipart/mixed";
    let mut of_related_parts = b"From: a@b.c\nContent-Type: multipart/related".to_vec();
    of_related_parts.extend_from_slice(file.get(start.len()..).ok_or("the message has a body")?);
    names_give_way_whatever_the_room(&of_related_parts, || Settings::unbounded(ObjectKind::Mail))
}

#[test]
fn names_give_way_to_the_texts_checked_for_links() -> Outcome {
    let part = "--b\nContent-Type: text/html\nContent-Transfer-Encoding: base64\n\nPGEgaHJlZj1odHRwOi8vYS5iPg==\n";
    names_give_way_whatever_the_room(&message_of_named_parts_before(200, part), || Settings {
        texts_in_mail: TextsInMail::ReadAsPagesFor(SoughtInAText::StyleImagesAndLinks),
        ..Settings::unbounded(ObjectKind::Mail)
    })
}

fn mailbox_of_named_parts_and_bounces(named: usize, bounces: usize) -> Vec<u8> {
    let mut file = b"From a@b.c Thu Jan  1 00:00:00 1970\n".to_vec();
    file.extend(message_of_parts_named(&vec![1500; named]));
    file.extend_from_slice(b"\nFrom a@b.c Thu Jan  1 00:00:00 1970\nFrom: a@b.c\nSubject: g\n\n");
    file.extend(b"To: someone\nContent-Type: application/x\n\nbody\n".repeat(bounces));
    file
}

#[test]
fn names_give_way_to_the_bounces_found_in_the_text_of_a_message() -> Outcome {
    let line_typing = mail_line_typing()?;
    for (named, bounces) in [(10, 60), (20, 100), (10, 1)] {
        names_give_way_whatever_the_room(
            &mailbox_of_named_parts_and_bounces(named, bounces),
            || Settings {
                type_magic: Some(line_typing),
                ..Settings::unbounded(ObjectKind::Mail)
            },
        )?;
    }
    Ok(())
}

#[test]
fn no_name_is_held_for_extra_content() -> Outcome {
    let file = message_of_parts_named(&[1000; 100]);
    let extra = |names_of_mail_parts| {
        walked(
            &MAIL_MESSAGES,
            file.clone(),
            &Settings {
                regenerated_reading: BoundedMemory::bounded_by(Some(40_000)),
                names_of_mail_parts,
                content_being_scanned: ContentBeingScanned::Extra,
                ..Settings::unbounded(ObjectKind::Mail)
            },
        )
    };

    let tested = extra(NamesOfMailParts::Tested)?;
    let not_tested = extra(NamesOfMailParts::NotTested)?;

    assert_eq!((tested.parts, tested.names), (100, 0));
    assert!(!tested.named(Limit::RegeneratedReadingMemory));
    assert_eq!(tested.work_spent, not_tested.work_spent);
    Ok(())
}

#[test]
fn a_name_of_a_part_without_room_is_left_out_alone_and_names_the_limit() -> Outcome {
    let settings = Settings {
        regenerated_reading: BoundedMemory::bounded_by(Some(20_000)),
        ..Settings::unbounded(ObjectKind::Mail)
    };

    let walked = walked(
        &MAIL_MESSAGES,
        message_of_parts_named(&[5, 30_000, 5]),
        &settings,
    )?;

    assert_eq!((walked.parts, walked.names), (3, 2));
    assert!(
        walked.named(Limit::RegeneratedReadingMemory),
        "{:?}",
        walked.refusals
    );
    Ok(())
}

const SIZES_IN_A_DATA_DESCRIPTOR: u16 = 0x0008;

fn zip_of_members_sized_by_data_descriptors(
    members: usize,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    const LOCAL: usize = 30 + 1 + 1 + 16;
    let mut file = Vec::new();
    for _ in 0..members {
        file.extend_from_slice(b"PK\x03\x04");
        file.extend_from_slice(&20u16.to_le_bytes());
        file.extend_from_slice(&SIZES_IN_A_DATA_DESCRIPTOR.to_le_bytes());
        file.extend_from_slice(&[0; 6]);
        file.extend_from_slice(&[0; 12]);
        file.extend_from_slice(&1u16.to_le_bytes());
        file.extend_from_slice(&0u16.to_le_bytes());
        file.extend_from_slice(b"ax");
        file.extend_from_slice(b"PK\x07\x08");
        file.extend_from_slice(&0u32.to_le_bytes());
        file.extend_from_slice(&1u32.to_le_bytes());
        file.extend_from_slice(&1u32.to_le_bytes());
    }
    let central_start = u32::try_from(file.len())?;
    for member in 0..members {
        file.extend_from_slice(b"PK\x01\x02");
        file.extend_from_slice(&[20, 0, 20, 0]);
        file.extend_from_slice(&SIZES_IN_A_DATA_DESCRIPTOR.to_le_bytes());
        file.extend_from_slice(&[0; 6]);
        file.extend_from_slice(&0u32.to_le_bytes());
        file.extend_from_slice(&1u32.to_le_bytes());
        file.extend_from_slice(&1u32.to_le_bytes());
        file.extend_from_slice(&1u16.to_le_bytes());
        file.extend_from_slice(&[0; 12]);
        file.extend_from_slice(&u32::try_from(member * LOCAL)?.to_le_bytes());
        file.push(b'a');
    }
    let central_length = u32::try_from(file.len())?.saturating_sub(central_start);
    let count = u16::try_from(members.min(usize::from(u16::MAX)))?;
    file.extend_from_slice(b"PK\x05\x06");
    file.extend_from_slice(&[0; 4]);
    file.extend_from_slice(&count.to_le_bytes());
    file.extend_from_slice(&count.to_le_bytes());
    file.extend_from_slice(&central_length.to_le_bytes());
    file.extend_from_slice(&central_start.to_le_bytes());
    file.extend_from_slice(&[0; 2]);
    Ok(file)
}

#[test]
fn a_zip_whose_central_records_are_cut_still_scans_the_fitting_members_sized_by_data_descriptors()
-> Outcome {
    let members = 5000;
    let file = zip_of_members_sized_by_data_descriptors(members)?;
    let whole = walked(
        &ZIP_ARCHIVES,
        file.clone(),
        &Settings::unbounded(ObjectKind::Zip),
    )?;
    let settings = Settings {
        regenerated_reading: BoundedMemory::bounded_by(Some(u64::try_from(64 * KIBIBYTE)?)),
        ..Settings::unbounded(ObjectKind::Zip)
    };

    let cut = walked(&ZIP_ARCHIVES, file, &settings)?;

    assert!(
        cut.named(Limit::RegeneratedReadingMemory),
        "{:?}",
        cut.refusals
    );
    assert!(
        cut.parts > 0 && cut.parts < whole.parts,
        "{} members scanned of {} when the list is cut",
        cut.parts,
        whole.parts
    );
    Ok(())
}

struct Pulled {
    failed: bool,
    named: bool,
}

fn pulled_within_a_budget(
    file: &[u8],
    reading_memory: u64,
    budget: u64,
) -> Result<Pulled, Box<dyn std::error::Error>> {
    let settings = Settings {
        regenerated_reading: BoundedMemory::bounded_by(Some(reading_memory)),
        ..Settings::unbounded(ObjectKind::Ole2)
    };
    let held = ProducedBytesHeld::default();
    let object = Object::held(file.to_vec(), WorkMeter::allowing(budget));
    let mut opening = settings.context(&held);
    let mut parts = OLE2_DOCUMENTS.open(object, &mut opening)?;
    let mut refusals = opening.into_refusals();
    let mut failed = false;
    loop {
        let mut context = settings.context(&held);
        let output = parts.next(&mut context);
        refusals.extend(context.into_refusals());
        match output {
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(_) => {
                failed = true;
                break;
            }
        }
    }
    let named = refusals
        .iter()
        .any(|reached| matches!(reached, Reached::Silently(Limit::RegeneratedReadingMemory)));
    Ok(Pulled { failed, named })
}

#[test]
fn an_ole2_pull_cut_short_by_an_error_after_a_refused_reading_still_names_the_refusal() -> Outcome {
    let file = ole2_of_streams_sharing_one_chain_in_the_mini_stream(2, 16 * KIBIBYTE)?;
    let reading_memory = 2560;
    let mut cut_short_and_named = 0;
    for budget in 0..200 {
        let pulled = pulled_within_a_budget(&file, reading_memory, budget)?;
        if pulled.failed && pulled.named {
            cut_short_and_named += 1;
        }
    }

    assert!(cut_short_and_named > 0);
    Ok(())
}
