#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

use std::cell::Cell;
use std::fmt::Write as _;
use std::rc::Rc;

use debar_formats::{
    BoundedMemory, ByteStore, ContextOfTheObject, DEFAULT_DEEPEST_RTF_OBJECT_DATA,
    DecoderHistoryHeld, FormatModule, Limit, ModuleContext, ModuleError, ModuleOutput, Object,
    PartBytes, ProducedBytesHeld, Production, RTF_DOCUMENTS, Reached, Room, ScanRoom, StoreError,
    StoreFault,
};
use debar_image::ObjectKind;
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};

fn as_length(bytes: usize) -> u64 {
    u64::try_from(bytes).unwrap()
}

#[derive(Default)]
struct BytesKept {
    live: Rc<Cell<u64>>,
}

impl BytesKept {
    fn live(&self) -> u64 {
        self.live.get()
    }
}

impl ByteStore for BytesKept {
    fn produce(&self) -> Result<Box<dyn Production>, StoreError> {
        Ok(Box::new(Producing {
            bytes: Vec::new(),
            live: Rc::clone(&self.live),
        }))
    }

    fn memory_it_can_give_back(&self) -> u64 {
        0
    }

    fn give_back_memory(&self, _bytes: u64) {}
}

struct Producing {
    bytes: Vec<u8>,
    live: Rc<Cell<u64>>,
}

impl Production for Producing {
    fn write(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        self.bytes.extend_from_slice(bytes);
        self.live.set(self.live.get() + as_length(bytes.len()));
        Ok(())
    }

    fn length(&self) -> u64 {
        as_length(self.bytes.len())
    }

    fn read_back(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.bytes.as_slice().read_at(offset, into)
    }

    fn kept_whole(&self) -> Result<(), &StoreFault> {
        Ok(())
    }

    fn finished(mut self: Box<Self>) -> Rc<dyn ObjectBytes> {
        Rc::new(Unit {
            bytes: std::mem::take(&mut self.bytes),
            live: Rc::clone(&self.live),
        })
    }
}

impl Drop for Producing {
    fn drop(&mut self) {
        self.live.set(self.live.get() - as_length(self.bytes.len()));
    }
}

struct Unit {
    bytes: Vec<u8>,
    live: Rc<Cell<u64>>,
}

impl ObjectBytes for Unit {
    fn length(&self) -> u64 {
        as_length(self.bytes.len())
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.bytes.as_slice().read_at(offset, into)
    }
}

impl Drop for Unit {
    fn drop(&mut self) {
        self.live.set(self.live.get() - as_length(self.bytes.len()));
    }
}

struct WatchedRoom {
    largest_file: Option<u64>,
    room_to_hold: Option<u64>,
    held: Cell<u64>,
    kept_beyond: Cell<u64>,
}

impl ScanRoom for WatchedRoom {
    fn room(&self) -> Room {
        Room {
            scan_time_spent: false,
            largest_file: self.largest_file,
            scan_bytes_left: self.room_to_hold,
            files_left: None,
        }
    }

    fn room_to_hold(&self) -> Option<u64> {
        self.room_to_hold.map(|room| {
            room.saturating_sub(self.held.get())
                .saturating_sub(self.kept_beyond.get())
        })
    }

    fn hold(&self, bytes: u64) {
        self.held.set(bytes);
    }

    fn keep_beyond_a_handed_on_part(&self, bytes: u64) {
        self.kept_beyond.set(bytes);
    }

    fn set_aside_for_later_views(&self, _: u64) {}

    fn take_up_what_was_set_aside(&self) {}
}

struct Pulled {
    children: Vec<u64>,
    reached: Vec<Reached>,
}

fn context<'s>(
    room: &'s WatchedRoom,
    store: &'s BytesKept,
    deepest: u64,
    held: &ProducedBytesHeld,
    reading: &BoundedMemory,
) -> ModuleContext<'s> {
    ModuleContext::new(
        ContextOfTheObject {
            room: room.room(),
            room_to_produce: u64::MAX,
            most_files: None,
            deepest_level: 16,
            most_decoded_script_bytes: None,
            largest_page_normalised: None,
            largest_page_without_tags: None,
            largest_text_normalised: None,
            largest_vba_module: None,
            deepest_rtf_object_data: deepest,
            largest_decoder_history: 0,
            found_inside_another: false,
            facts_wanted: false,
            records_wanted: false,
            current_kind: ObjectKind::RichText,
            text_normalised_in_pieces_of: None,
        },
        None,
        WorkMeter::unlimited(),
        held,
        &DecoderHistoryHeld::default(),
        reading,
    )
    .watching_the_room_of(room)
    .keeping_produced_bytes_in(store)
}

fn pulled(
    rtf: String,
    room: &WatchedRoom,
    deepest: u64,
    each_child: &mut dyn FnMut(u64, &BytesKept, &WatchedRoom),
) -> Result<Pulled, ModuleError> {
    pulled_within(&BoundedMemory::default(), rtf, room, deepest, each_child)
}

fn pulled_within(
    reading: &BoundedMemory,
    rtf: String,
    room: &WatchedRoom,
    deepest: u64,
    each_child: &mut dyn FnMut(u64, &BytesKept, &WatchedRoom),
) -> Result<Pulled, ModuleError> {
    let held = ProducedBytesHeld::default();
    let store = BytesKept::default();
    let mut opening = context(room, &store, deepest, &held, reading);
    let mut objects = RTF_DOCUMENTS.open(
        Object::held(rtf.into_bytes(), WorkMeter::unlimited()),
        &mut opening,
    )?;
    let mut found = Pulled {
        children: Vec::new(),
        reached: opening.into_refusals(),
    };
    loop {
        let mut pulling = context(room, &store, deepest, &held, reading);
        let output = objects.next(&mut pulling);
        found.reached.extend(pulling.into_refusals());
        match output? {
            None => return Ok(found),
            Some(ModuleOutput::Part(part)) => {
                if let PartBytes::Kept(bytes) = part.bytes {
                    each_child(bytes.length(), &store, room);
                    found.children.push(bytes.length());
                }
            }
            Some(_) => {}
        }
    }
}

fn work_to_read(rtf: String) -> Result<u64, ModuleError> {
    let work = WorkMeter::unlimited();
    let (room, held, store) = (
        unbounded_room(),
        ProducedBytesHeld::default(),
        BytesKept::default(),
    );
    let reading = BoundedMemory::default();
    let deepest = DEFAULT_DEEPEST_RTF_OBJECT_DATA;
    let mut opening = context(&room, &store, deepest, &held, &reading);
    let rtf = Object::held(rtf.into_bytes(), work.clone());
    let mut objects = RTF_DOCUMENTS.open(rtf, &mut opening)?;
    while objects
        .next(&mut context(&room, &store, deepest, &held, &reading))?
        .is_some()
    {}
    Ok(work.spent())
}

#[test]
fn every_byte_of_object_data_costs_work_even_when_it_is_no_digit() -> Result<(), ModuleError> {
    const BYTES: usize = 70_000;
    const MOST_BYTES_FOR_A_UNIT: u64 = 7;
    let holding = |word: &str| {
        format!(
            "{{\\rtf1{{\\object{{\\*\\{word} {}}}}}}}",
            "z".repeat(BYTES)
        )
    };

    let as_object_data = work_to_read(holding("objdata"))?;
    let as_text = work_to_read(holding("objtext"))?;

    let more = as_object_data - as_text;
    assert!(more >= as_length(BYTES) / MOST_BYTES_FOR_A_UNIT, "{more}");
    Ok(())
}

#[test]
fn every_object_ended_costs_work_even_when_it_holds_nothing() -> Result<(), ModuleError> {
    const OBJECTS: usize = 2_000;
    const LEAST_UNITS_FOR_AN_OBJECT: u64 = 10;
    let objects_of = |header: &[u8]| {
        let object = format!("{{\\object{{\\*\\objdata {}}}}}", hex(header));
        format!("{{\\rtf1{}}}", object.repeat(OBJECTS))
    };
    let whole = ole1_object(b"A\0", b"");
    let mut without_an_end = whole.clone();
    without_an_end[8] = 0xff;

    let ended = work_to_read(objects_of(&whole))?;
    let never_ended = work_to_read(objects_of(&without_an_end))?;

    let more = ended.saturating_sub(never_ended);
    assert!(
        more >= as_length(OBJECTS) * LEAST_UNITS_FOR_AN_OBJECT,
        "{more}"
    );
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        write!(text, "{byte:02x}").unwrap();
        text
    })
}

fn ole1_object(class: &[u8], native: &[u8]) -> Vec<u8> {
    [
        b"\x01\x05\x00\x00\x02\x00\x00\x00".as_slice(),
        &u32::try_from(class.len()).unwrap().to_le_bytes(),
        class,
        &[0; 8],
        &u32::try_from(native.len()).unwrap().to_le_bytes(),
        native,
    ]
    .concat()
}

fn package_with_a_long_label(label_bytes: usize, payload: &[u8]) -> Vec<u8> {
    [
        b"\x02\x00".as_slice(),
        &vec![b'L'; label_bytes],
        b"\x00C:\\source\x00\x00\x00\x03\x00\x00\x00\x00\x00C:\\temp\x00",
        &u32::try_from(payload.len()).unwrap().to_le_bytes(),
        payload,
    ]
    .concat()
}

fn unbounded_room() -> WatchedRoom {
    WatchedRoom {
        largest_file: None,
        room_to_hold: None,
        held: Cell::new(0),
        kept_beyond: Cell::new(0),
    }
}

#[test]
fn every_byte_kept_for_a_packaged_file_counts_against_the_room_to_keep_while_it_is_out()
-> Result<(), ModuleError> {
    let payload = vec![0x41; 500];
    let native = package_with_a_long_label(60_000, &payload);
    let rtf = format!(
        "{{\\rtf1{{\\object{{\\*\\objdata {}}}}}}}",
        hex(&ole1_object(b"Package\0", &native))
    );
    let room = unbounded_room();
    let mut uncharged = Vec::new();

    let found = pulled(
        rtf,
        &room,
        DEFAULT_DEEPEST_RTF_OBJECT_DATA,
        &mut |length, store, room| {
            let charged = length + room.held.get() + room.kept_beyond.get();
            if store.live() > charged {
                uncharged.push(store.live() - charged);
            }
        },
    )?;

    assert_eq!(found.children, [500]);
    assert_eq!(uncharged, Vec::<u64>::new());
    assert_eq!(room.held.get(), 0);
    assert_eq!(room.kept_beyond.get(), 0);
    Ok(())
}

fn nested_four_deep_holding_a_child_then_a_fifth_group() -> String {
    let child = hex(&ole1_object(
        b"Word\0",
        &[0xd0, 0xcf, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
    ));
    let fifth = "{x}";
    format!(
        "{{\\rtf1{{\\object{{\\*\\objdata {}{child}{fifth}{}}}}}",
        "{\\objdata ".repeat(4),
        "}".repeat(5)
    )
}

#[test]
fn a_group_past_the_object_data_depth_names_the_depth_whatever_room_is_left()
-> Result<(), ModuleError> {
    let mut child_found_at_some_room = false;
    for room_to_hold in (0..16_384).step_by(16) {
        let room = WatchedRoom {
            largest_file: None,
            room_to_hold: Some(room_to_hold),
            held: Cell::new(0),
            kept_beyond: Cell::new(0),
        };
        let found = pulled(
            nested_four_deep_holding_a_child_then_a_fifth_group(),
            &room,
            4,
            &mut |_, _, _| {},
        )?;
        if found.children.is_empty() {
            continue;
        }
        child_found_at_some_room = true;
        assert!(
            found
                .reached
                .contains(&Reached::Silently(Limit::RtfObjectDataDepth)),
            "with {room_to_hold} bytes of room: {:?}",
            found.reached
        );
        assert!(
            !found
                .reached
                .iter()
                .any(|reached| matches!(reached, Reached::Silently(Limit::LargestScan))),
            "with {room_to_hold} bytes of room: {:?}",
            found.reached
        );
    }
    assert!(child_found_at_some_room);
    Ok(())
}

#[test]
fn group_records_stop_at_the_memory_for_container_reading_and_let_go_of_it()
-> Result<(), ModuleError> {
    let groups = 200_000;
    let rtf = format!(
        "{{\\rtf1{{\\object{{\\*\\objdata {}}}}}}}",
        "{\\objdata ".repeat(groups)
    );
    let room = unbounded_room();
    let reading = BoundedMemory::bounded_by(Some(1 << 20));

    let found = pulled_within(&reading, rtf, &room, u64::MAX, &mut |_, _, _| {})?;

    assert_eq!(reading.held(), 0);
    assert_eq!(room.held.get(), 0);

    assert!(
        found
            .reached
            .contains(&Reached::Silently(Limit::RegeneratedReadingMemory)),
        "{:?}",
        found.reached
    );
    assert!(
        !found
            .reached
            .iter()
            .any(|reached| matches!(reached, Reached::Silently(Limit::LargestScan))),
        "{:?}",
        found.reached
    );
    Ok(())
}

fn prose_then_a_child(prose_bytes: usize) -> String {
    let child = hex(&ole1_object(
        b"Word\0",
        &[0xd0, 0xcf, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
    ));
    format!(
        "{{\\rtf1 {}{{\\object{{\\*\\objdata {child}}}}}}}",
        "p".repeat(prose_bytes)
    )
}

#[test]
fn an_object_is_found_wherever_it_lies_within_a_block_the_reference_reads()
-> Result<(), ModuleError> {
    let mut not_found = Vec::new();
    for prose_bytes in 0..8_000 {
        let found = pulled(
            prose_then_a_child(prose_bytes),
            &unbounded_room(),
            DEFAULT_DEEPEST_RTF_OBJECT_DATA,
            &mut |_, _, _| {},
        )?;
        if found.children != [12] || !found.reached.is_empty() {
            not_found.push(prose_bytes);
        }
    }
    assert_eq!(not_found, Vec::<usize>::new());
    Ok(())
}

#[test]
fn a_document_whose_text_does_not_fit_the_memory_for_container_reading_names_it()
-> Result<(), ModuleError> {
    let reading = BoundedMemory::bounded_by(Some(4096));
    let found = pulled_within(
        &reading,
        prose_then_a_child(8_000),
        &unbounded_room(),
        DEFAULT_DEEPEST_RTF_OBJECT_DATA,
        &mut |_, _, _| {},
    )?;
    assert_eq!(found.children, Vec::<u64>::new());
    assert_eq!(
        found.reached,
        [Reached::Silently(Limit::RegeneratedReadingMemory)]
    );
    assert_eq!(reading.held(), 0);
    Ok(())
}

#[test]
fn an_object_there_is_no_room_to_keep_is_named() -> Result<(), ModuleError> {
    for most in (0..16_384).step_by(8) {
        let found = pulled_within(
            &BoundedMemory::bounded_by(Some(most)),
            prose_then_a_child(0),
            &unbounded_room(),
            DEFAULT_DEEPEST_RTF_OBJECT_DATA,
            &mut |_, _, _| {},
        )?;
        assert!(
            found.children == [12]
                || found
                    .reached
                    .contains(&Reached::Silently(Limit::RegeneratedReadingMemory)),
            "within {most}: {:?}",
            found.reached
        );
    }
    Ok(())
}

fn an_object_interrupted_by_others(times: usize, bytes_between: usize) -> String {
    let mut compound = vec![0xd0, 0xcf];
    compound.resize(times * bytes_between, 0x41);
    let mut header = ole1_object(b"Word\0", &compound);
    header.truncate(header.len() - compound.len());
    let other = hex(&ole1_object(b"Word\0", &[0xd0, 0xcf, 1, 2, 3]));
    let mut data = hex(&header);
    for between in compound.chunks(bytes_between) {
        write!(data, "{}{{\\objdata {other}}}", hex(between)).unwrap();
    }
    format!("{{\\rtf1{{\\object{{\\*\\objdata {data}}}}}}}")
}

#[test]
fn each_piece_an_interrupted_object_is_kept_in_is_charged_beside_its_place_in_the_list()
-> Result<(), ModuleError> {
    const PIECES: usize = 1_000;
    const HELD_BY_A_STORE_FOR_A_PIECE: u64 = 128;
    let reading = BoundedMemory::default();
    let mut held_while_the_object_is_out = None;

    pulled_within(
        &reading,
        an_object_interrupted_by_others(PIECES, 4),
        &unbounded_room(),
        DEFAULT_DEEPEST_RTF_OBJECT_DATA,
        &mut |length, _, _| {
            if length == as_length(PIECES * 4) {
                held_while_the_object_is_out = Some(reading.held());
            }
        },
    )?;

    let held = held_while_the_object_is_out.unwrap();
    assert!(
        held >= as_length(PIECES) * HELD_BY_A_STORE_FOR_A_PIECE,
        "{held}"
    );
    Ok(())
}

#[test]
fn the_text_read_at_once_and_what_it_decodes_to_are_both_held_while_a_child_is_out()
-> Result<(), ModuleError> {
    const TEXT_READ_AT_ONCE: u64 = 8192;
    const MOST_IT_DECODES_TO: u64 = TEXT_READ_AT_ONCE / 2;
    let reading = BoundedMemory::default();
    let mut held = None;
    pulled_within(
        &reading,
        prose_then_a_child(20_000),
        &unbounded_room(),
        DEFAULT_DEEPEST_RTF_OBJECT_DATA,
        &mut |_, _, _| held = Some(reading.held()),
    )?;
    assert!(
        held >= Some(TEXT_READ_AT_ONCE + MOST_IT_DECODES_TO),
        "{held:?}"
    );
    Ok(())
}

#[test]
fn an_object_cut_short_where_a_limit_ended_the_reading_names_that_limit_alone()
-> Result<(), ModuleError> {
    let mut object = ole1_object(b"Word\0", &[&[0xd0, 0xcf][..], &[0x41; 200]].concat());
    object.truncate(object.len() - 100);
    let rtf = format!(
        "{{\\rtf1{{\\object{{\\*\\objdata {}{}",
        "{\\objdata ".repeat(4),
        hex(&object)
    );
    let cut_by_the_end_of_the_file = pulled(rtf.clone(), &unbounded_room(), 4, &mut |_, _, _| {})?;
    let cut_by_the_limit = pulled(rtf + "{x}", &unbounded_room(), 4, &mut |_, _, _| {})?;

    assert_eq!(cut_by_the_end_of_the_file.children, [102]);
    assert_eq!(
        cut_by_the_end_of_the_file.reached,
        [Reached::Silently(Limit::DamagedStructure)]
    );
    assert_eq!(cut_by_the_limit.children, [102]);
    assert_eq!(
        cut_by_the_limit.reached,
        [Reached::Silently(Limit::RtfObjectDataDepth)]
    );
    Ok(())
}
