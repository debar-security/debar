#![forbid(unsafe_code)]

use std::alloc::System;
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

use cap::Cap;
use debar_formats::{
    ByteStore, ChargedRoom, ContextOfTheObject, DEFAULT_DEEPEST_RTF_OBJECT_DATA,
    DecoderHistoryHeld, FormatModule, HTML_PAGES, ModuleContext, ModuleError, ModuleOutput, Object,
    PartBytes, PartOutcome, ProducedBytesHeld, Production, Room, StoreError, StoreFault,
};
use debar_image::ObjectKind;
use debar_matching::WorkMeter;
use debar_platform::input::{FileChange, InputError, ObjectBytes};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

static MEASURING_THE_ALLOCATOR: Mutex<()> = Mutex::new(());

static MOST_ALLOCATED: AtomicUsize = AtomicUsize::new(0);

const MEBIBYTE: usize = 1024 * 1024;
const LINE: &[u8] = b"<b>word</b> some text of a page that is mostly text\n";

type Outcome = Result<(), Box<dyn std::error::Error>>;

fn mostly_text_page(length: usize) -> Vec<u8> {
    let mut page = b"<html>".to_vec();
    while page.len() < length.saturating_sub(LINE.len()) {
        page.extend_from_slice(LINE);
    }
    page
}

fn sample_the_allocator() {
    MOST_ALLOCATED.fetch_max(ALLOCATOR.allocated(), Ordering::Relaxed);
}

struct ChargedLikeTheStore(ProducedBytesHeld);

struct ChargedPieces {
    pieces: Vec<Vec<u8>>,
    charged: Vec<ChargedRoom>,
    held: ProducedBytesHeld,
}

struct Kept {
    bytes: Vec<u8>,
    _charged: Vec<ChargedRoom>,
}

impl ByteStore for ChargedLikeTheStore {
    fn produce(&self) -> Result<Box<dyn Production>, StoreError> {
        Ok(Box::new(ChargedPieces {
            pieces: Vec::new(),
            charged: Vec::new(),
            held: self.0.clone(),
        }))
    }

    fn memory_it_can_give_back(&self) -> u64 {
        0
    }

    fn give_back_memory(&self, _bytes: u64) {}
}

impl Production for ChargedPieces {
    fn write(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        self.pieces.push(bytes.to_vec());
        self.charged
            .push(ChargedRoom::charged_to(&self.held, bytes.length()));
        sample_the_allocator();
        Ok(())
    }

    fn length(&self) -> u64 {
        self.pieces
            .iter()
            .map(|piece| piece.as_slice().length())
            .sum()
    }

    fn read_back(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.pieces.concat().as_slice().read_at(offset, into)
    }

    fn kept_whole(&self) -> Result<(), &StoreFault> {
        Ok(())
    }

    fn finished(self: Box<Self>) -> Rc<dyn ObjectBytes> {
        Rc::new(Kept {
            bytes: self.pieces.concat(),
            _charged: self.charged,
        })
    }
}

impl ObjectBytes for Kept {
    fn length(&self) -> u64 {
        self.bytes.as_slice().length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.bytes.as_slice().read_at(offset, into)
    }
}

fn context<'c>(
    room: u64,
    held: &'c ProducedBytesHeld,
    store: &'c ChargedLikeTheStore,
    last_part: Option<PartOutcome>,
) -> ModuleContext<'c> {
    ModuleContext::new(
        ContextOfTheObject {
            room: Room {
                scan_time_spent: false,
                largest_file: None,
                scan_bytes_left: None,
                files_left: None,
            },
            room_to_produce: room,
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
            current_kind: ObjectKind::Html,
            text_normalised_in_pieces_of: None,
        },
        last_part,
        WorkMeter::unlimited(),
        held,
        &DecoderHistoryHeld::default(),
        &debar_formats::BoundedMemory::default(),
    )
    .keeping_produced_bytes_in(store)
}

fn kept_length(output: Option<ModuleOutput<'_>>) -> Option<u64> {
    match output {
        Some(ModuleOutput::Part(part)) => match part.bytes {
            PartBytes::Kept(kept) => Some(kept.length()),
            _ => None,
        },
        _ => None,
    }
}

#[test]
fn the_views_of_a_page_together_hold_no_more_than_the_produced_bytes_held() -> Outcome {
    const PAGE_BYTES: usize = 4 * MEBIBYTE;
    let _measured_alone = MEASURING_THE_ALLOCATOR
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let room = u64::try_from(PAGE_BYTES)?;
    let page = Object::held(mostly_text_page(PAGE_BYTES), WorkMeter::unlimited());
    let held = ProducedBytesHeld::default();
    let store = ChargedLikeTheStore(held.clone());
    let before = ALLOCATOR.allocated();
    MOST_ALLOCATED.store(before, Ordering::Relaxed);

    let mut views = HTML_PAGES.open(page, &mut context(room, &held, &store, None))?;
    let mut last_part = None;
    let mut views_handed_on = 0;
    while let Some(length) = kept_length(views.next(&mut context(room, &held, &store, last_part))?)
    {
        sample_the_allocator();
        assert!(length > 0);
        views_handed_on += 1;
        last_part = Some(PartOutcome::Scanned);
    }

    let most = MOST_ALLOCATED
        .load(Ordering::Relaxed)
        .saturating_sub(before);
    assert_eq!(
        views_handed_on, 2,
        "the page without comments and without tags"
    );
    assert!(
        most <= PAGE_BYTES.saturating_add(MEBIBYTE),
        "{most} bytes allocated at once for the views of a {PAGE_BYTES}-byte page holding {room} produced bytes"
    );
    Ok(())
}

#[test]
fn a_view_held_beside_the_first_moved_into_the_store_is_never_held_twice() -> Outcome {
    const PAGE_BYTES: usize = 8 * MEBIBYTE;
    let _measured_alone = MEASURING_THE_ALLOCATOR
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let room = u64::try_from(8 * PAGE_BYTES)?;
    let page = Object::held(mostly_text_page(PAGE_BYTES), WorkMeter::unlimited());
    let held = ProducedBytesHeld::default();
    let store = ChargedLikeTheStore(held.clone());
    let mut views = HTML_PAGES.open(page, &mut context(room, &held, &store, None))?;
    let first = kept_length(views.next(&mut context(room, &held, &store, None))?);
    let held_beside = held.bytes();
    let before = ALLOCATOR.allocated();
    MOST_ALLOCATED.store(before, Ordering::Relaxed);

    let without_tags = kept_length(views.next(&mut context(
        room,
        &held,
        &store,
        Some(PartOutcome::Scanned),
    ))?);

    let most = MOST_ALLOCATED
        .load(Ordering::Relaxed)
        .saturating_sub(before);
    let without_tags = without_tags.ok_or("no page without tags")?;
    assert!(first.is_some());
    assert!(
        held_beside >= without_tags,
        "the page without tags, {without_tags} bytes, was not held beside the first view"
    );
    assert!(
        most <= MEBIBYTE,
        "{most} bytes allocated at once beyond the held view while moving a {without_tags}-byte view into the store"
    );
    Ok(())
}

struct ChangedBeforeItIsReadAgain {
    first: Vec<u8>,
    again: Vec<u8>,
}

impl ObjectBytes for ChangedBeforeItIsReadAgain {
    fn length(&self) -> u64 {
        self.first.as_slice().length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.first.as_slice().read_at(offset, into)
    }

    fn read_again_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.again.as_slice().read_at(offset, into)
    }
}

fn page_of_text_after(opening: &[u8]) -> Vec<u8> {
    let mut page = b"<html>".to_vec();
    page.extend_from_slice(opening);
    page.extend(std::iter::repeat_n(
        b'a',
        4096usize.saturating_sub(opening.len()),
    ));
    page
}

fn failure_of_a_page_without_tags_produced_again(
    first: Vec<u8>,
    again: Vec<u8>,
) -> Result<Option<FileChange>, Box<dyn std::error::Error>> {
    let document = ChangedBeforeItIsReadAgain { first, again };
    let held = ProducedBytesHeld::default();
    let store = ChargedLikeTheStore(held.clone());
    let page = Object::borrowed(&document, WorkMeter::unlimited());
    let mut views = HTML_PAGES.open(page, &mut context(0, &held, &store, None))?;
    let mut last_part = None;
    loop {
        match views.next(&mut context(0, &held, &store, last_part)) {
            Ok(Some(_)) => last_part = Some(PartOutcome::Scanned),
            Ok(None) => return Ok(None),
            Err(ModuleError::Input(InputError::ChangedWhileScanned(change))) => {
                return Ok(Some(change));
            }
            Err(other) => return Err(other.into()),
        }
    }
}

#[test]
fn a_page_without_tags_produced_again_shorter_fails_as_a_length_change() -> Outcome {
    let change = failure_of_a_page_without_tags_produced_again(
        page_of_text_after(b"aaaaaaa"),
        page_of_text_after(b"<b></b>"),
    )?;

    assert!(
        matches!(
            change,
            Some(FileChange::ProducedAgainAtAnotherLength { measured, produced_again })
                if produced_again < measured
        ),
        "{change:?}"
    );
    Ok(())
}

#[test]
fn a_page_without_tags_produced_again_longer_fails_as_a_length_change() -> Outcome {
    let change = failure_of_a_page_without_tags_produced_again(
        page_of_text_after(b"<b></b>"),
        page_of_text_after(b"aaaaaaa"),
    )?;

    assert!(
        matches!(
            change,
            Some(FileChange::ProducedAgainAtAnotherLength { measured, produced_again })
                if produced_again > measured
        ),
        "{change:?}"
    );
    Ok(())
}
