#![forbid(unsafe_code)]
#![allow(clippy::arithmetic_side_effects)]

#[path = "../../../acceptance/src/hostile_onenote_files.rs"]
#[allow(dead_code)]
mod hostile_onenote_files;
#[path = "../../../acceptance/src/onenote_file.rs"]
#[allow(dead_code)]
mod onenote_file;

use std::rc::Rc;

use debar_formats::{
    BoundedMemory, ByteStore, ContextOfTheObject, DEFAULT_DEEPEST_RTF_OBJECT_DATA,
    DecoderHistoryHeld, FormatModule, Limit, ModuleContext, ModuleError, ModuleOutput,
    ONENOTE_SECTIONS, Object, Part, PartBytes, PartRole, ProducedBytesHeld, Production, Reached,
    Room, Settlement, StoreError, StoreFault, WorkBeyondTheReference,
};
use debar_image::{FoundBy, ObjectKind};
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};
use hostile_onenote_files::pages_sharing_a_page;
use onenote_file::{
    Data, ENCRYPTION_KEY, Id, Object as Made, Package, ROOT_ROLE, Space, Stream, Value, Written,
    attachment, author, file_data_object, group_of, group_written, header_properties, id, identity,
    list_fragment, node, outline, outline_element, page, property_sets, section_of,
    section_on_disk, text,
};

const DISK_HEADER_BYTES: usize = 1024;
const TRANSACTIONS_AT: usize = 96;
const LOG_AT: usize = 160;
const ROOT_LIST_AT: usize = 172;
const EXPECTED_LENGTH_AT: usize = 196;
const ROOT_LIST: u32 = 0x10;
const END_OF_A_TRANSACTION: u32 = 1;
const OBJECT_NODE: u32 = 0x0a4;
const REFERS_TO_DATA: u32 = 1;
const FRAGMENT_BYTES: usize = 36;
const UNITS_FOR_A_FRAGMENT: u64 = 16;
const UNITS_FOR_THE_FIELDS_OF_A_FRAGMENT: u64 = 12;
const JUNK_AFTER_A_CHUNK: [u8; 8] = [0xee; 8];

const PAGE_MANIFEST_ELEMENT: usize = 0x100c;
const PAGE_REVISION: usize = 0x100d;
const PAGE_REVISION_ELEMENT: usize = 0x100e;
const PAGE_GROUP_ELEMENT: usize = 0x100f;
const FIRST_BLOB_ELEMENT: usize = 0x1010;
const PAGE_CONTENT: usize = 0x10_000;
const PAGE_METADATA: usize = 0x10_001;
const PAGE_CELL: usize = 0x10_003;
const BLOB_OF_THE_FIRST_FILE: usize = FIRST_BLOB_ELEMENT + 4;
const ADDED_GROUP: usize = 0x9000;
const ADDED_BLOB: usize = 0x9001;

const ATTACHED: usize = 0x100;
const OUTLINE: usize = 0x200;
const PARAGRAPH: usize = 0x201;
const AUTHOR: usize = 0x202;
const RICH_TEXT: usize = 0x300;
const STYLE: usize = 0x301;

const CELL_SCHEMA: [u8; 16] = [
    0xb4, 0x7c, 0x93, 0x1f, 0x6f, 0xb2, 0x5f, 0x44, 0xb9, 0xf8, 0x17, 0xe2, 0x01, 0x60, 0xe4, 0x61,
];
const HEADER_CELL_ROOT: [u8; 16] = [
    0x9c, 0x31, 0x5a, 0x1a, 0x6b, 0xc2, 0xaa, 0x41, 0xb9, 0xc5, 0x9b, 0xd8, 0xc4, 0x4e, 0x07, 0xd4,
];

const ATTACHED_FILE: &[u8] = b"the attached file";
const OTHER_FILE: &[u8] = b"another file, the one meant";
const THIRD_FILE: &[u8] = b"a third file";
const MARKED_AFTER_THE_END: &[u8] = b"file data marked after the package";

struct Counted;

struct Length(u64);

struct BeyondTheReference(WorkMeter);

impl WorkBeyondTheReference for BeyondTheReference {
    fn meter(&self) -> WorkMeter {
        self.0.clone()
    }
}

impl ByteStore for Counted {
    fn produce(&self) -> Result<Box<dyn Production>, StoreError> {
        Ok(Box::new(Length(0)))
    }

    fn memory_it_can_give_back(&self) -> u64 {
        0
    }

    fn give_back_memory(&self, _: u64) {}
}

impl Production for Length {
    fn write(&mut self, bytes: &[u8]) -> Result<(), StoreError> {
        self.0 = self
            .0
            .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        Ok(())
    }

    fn length(&self) -> u64 {
        self.0
    }

    fn read_back(&self, _: u64, _: &mut [u8]) -> Result<(), InputError> {
        Ok(())
    }

    fn kept_whole(&self) -> Result<(), &StoreFault> {
        Ok(())
    }

    fn finished(self: Box<Self>) -> Rc<dyn ObjectBytes> {
        Rc::new(*self)
    }
}

impl ObjectBytes for Length {
    fn length(&self) -> u64 {
        self.0
    }

    fn read_at(&self, _: u64, _: &mut [u8]) -> Result<(), InputError> {
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Window {
    offset: usize,
    length: usize,
}

struct Opened {
    parts: Vec<(Window, FoundBy)>,
    refusals: Vec<Reached>,
    units_beyond_the_reference: u64,
}

impl Opened {
    fn found_by(&self, wanted: FoundBy) -> Vec<&Window> {
        self.parts
            .iter()
            .filter(|(_, found_by)| *found_by == wanted)
            .map(|(window, _)| window)
            .collect()
    }

    fn by_the_reference(&self) -> Vec<&Window> {
        self.found_by(FoundBy::TheReference)
    }

    fn by_debar_alone(&self) -> Vec<&Window> {
        self.found_by(FoundBy::DebarAlone)
    }

    fn names(&self, limit: Limit) -> bool {
        self.refusals.contains(&Reached::BeyondTheReference(limit))
    }
}

fn part_of(output: ModuleOutput<'_>) -> Option<Part<'_>> {
    match output {
        ModuleOutput::Part(part) => Some(part),
        ModuleOutput::Settling {
            owed,
            settlement: Settlement::Part(part),
        } => {
            owed.settled_by_the_scan();
            Some(part)
        }
        _ => None,
    }
}

fn opened(file: &[u8]) -> Result<Opened, ModuleError> {
    let held = ProducedBytesHeld::default();
    let work = WorkMeter::unlimited();
    let beyond = BeyondTheReference(WorkMeter::unlimited());
    let context = ModuleContext::new(
        ContextOfTheObject {
            room: Room {
                scan_time_spent: false,
                largest_file: None,
                scan_bytes_left: None,
                files_left: None,
            },
            room_to_produce: u64::MAX,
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
            current_kind: ObjectKind::OneNote,
            text_normalised_in_pieces_of: None,
        },
        None,
        work.clone(),
        &held,
        &DecoderHistoryHeld::default(),
        &BoundedMemory::bounded_by(None),
    )
    .keeping_produced_bytes_in(&Counted);
    let mut context = context
        .keeping_bytes_beyond_the_reference_in(&Counted)
        .reading_beyond_the_reference_within(BoundedMemory::bounded_by(None))
        .metering_work_beyond_the_reference_by(&beyond);
    let object = Object::held(file.to_vec(), work);
    let mut source = ONENOTE_SECTIONS.open(object, &mut context)?;
    let mut parts = Vec::new();
    while let Some(output) = source.next(&mut context)? {
        let Some(Part {
            bytes: PartBytes::Window { offset, length },
            role: PartRole::Child { found_by, .. },
        }) = part_of(output)
        else {
            continue;
        };
        let window = Window {
            offset: usize::try_from(offset).unwrap_or(usize::MAX),
            length: usize::try_from(length).unwrap_or(usize::MAX),
        };
        parts.push((window, found_by));
    }
    Ok(Opened {
        parts,
        refusals: context.into_refusals(),
        units_beyond_the_reference: beyond.0.spent(),
    })
}

fn place_of(wanted: &[u8], within: &[u8]) -> usize {
    within
        .windows(wanted.len())
        .position(|window| window == wanted)
        .unwrap_or(usize::MAX)
}

fn window_of(wanted: &[u8], within: &[u8]) -> Window {
    Window {
        offset: place_of(wanted, within),
        length: wanted.len(),
    }
}

fn number(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

fn short(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

fn put(file: &mut [u8], at: usize, bytes: &[u8]) {
    for (place, byte) in file.iter_mut().skip(at).zip(bytes) {
        *place = *byte;
    }
}

#[derive(Clone, Copy)]
struct Chunk {
    start: usize,
    length: usize,
}

impl Chunk {
    fn bytes(self) -> Vec<u8> {
        [
            number(self.start).to_le_bytes().as_slice(),
            &short(self.length).to_le_bytes(),
        ]
        .concat()
    }
}

struct Disk(Vec<u8>);

impl Disk {
    fn new() -> Self {
        let mut header = section_on_disk(&[]).bytes;
        header.truncate(DISK_HEADER_BYTES);
        put(&mut header, TRANSACTIONS_AT, &0u32.to_le_bytes());
        Self(header)
    }

    fn next_place(&mut self) -> usize {
        self.0.resize(self.0.len().next_multiple_of(8), 0);
        self.0.len()
    }

    fn holding(&mut self, bytes: &[u8]) -> Chunk {
        let start = self.next_place();
        self.0.extend_from_slice(bytes);
        Chunk {
            start,
            length: bytes.len(),
        }
    }

    fn properties(&mut self, value: &[u8]) -> Chunk {
        let (mut set, _) = property_sets(&[(0x2222, Value::Bytes(value.to_vec()))]);
        set.resize(set.len().next_multiple_of(8), 0);
        let chunk = self.holding(&set);
        self.0.extend_from_slice(&JUNK_AFTER_A_CHUNK);
        chunk
    }

    fn rooted_at(&mut self, root: Chunk) {
        put(&mut self.0, ROOT_LIST_AT, &root.bytes());
    }

    fn root_list(&mut self, nodes: &[u8]) {
        let root = self.holding(&list_fragment(ROOT_LIST, 0, nodes, None));
        self.rooted_at(root);
    }

    fn logged(&mut self, transactions: u32, log: Chunk) {
        put(&mut self.0, TRANSACTIONS_AT, &transactions.to_le_bytes());
        put(&mut self.0, LOG_AT, &log.bytes());
    }

    fn finished(mut self) -> Vec<u8> {
        let length = number(self.0.len()).to_le_bytes();
        put(&mut self.0, EXPECTED_LENGTH_AT, &length);
        self.0
    }
}

fn object_node(chunk: Chunk) -> Vec<u8> {
    node(OBJECT_NODE, REFERS_TO_DATA, chunk.start, chunk.length, &[])
}

fn node_in_forms(start_form: u32, length_form: u32, start: u64, length: u64) -> Vec<u8> {
    let start = match start_form {
        0 => start.to_le_bytes().to_vec(),
        1 => start.to_le_bytes().into_iter().take(4).collect(),
        2 => (start / 8).to_le_bytes().into_iter().take(2).collect(),
        _ => (start / 8).to_le_bytes().into_iter().take(4).collect(),
    };
    let length = match length_form {
        0 => length.to_le_bytes().into_iter().take(4).collect(),
        1 => length.to_le_bytes().to_vec(),
        2 => (length / 8).to_le_bytes().into_iter().take(1).collect(),
        _ => (length / 8)
            .to_le_bytes()
            .into_iter()
            .take(2)
            .collect::<Vec<u8>>(),
    };
    let size = short(4 + start.len() + length.len());
    let header = OBJECT_NODE
        | size << 10
        | start_form << 23
        | length_form << 25
        | REFERS_TO_DATA << 27
        | 1 << 31;
    [header.to_le_bytes().as_slice(), &start, &length].concat()
}

#[test]
fn every_form_a_node_writes_a_reference_in_is_followed() -> Result<(), ModuleError> {
    let value = [b'v'; 64];
    for start_form in 0..4 {
        for length_form in 0..4 {
            let mut disk = Disk::new();
            let chunk = disk.properties(&value);
            disk.root_list(&node_in_forms(
                start_form,
                length_form,
                number(chunk.start),
                number(chunk.length),
            ));
            let file = disk.finished();
            let opened = opened(&file)?;
            let forms = format!("start form {start_form}, length form {length_form}");
            assert_eq!(
                opened.by_debar_alone(),
                [&window_of(&value, &file)],
                "{forms}"
            );
            assert!(opened.refusals.is_empty(), "{forms}: {:?}", opened.refusals);
        }
    }
    Ok(())
}

#[test]
fn a_short_start_of_all_ones_names_no_place() -> Result<(), ModuleError> {
    let mut disk = Disk::new();
    disk.root_list(&node_in_forms(1, 0, u64::from(u32::MAX), 64));
    let opened = opened(&disk.finished())?;
    assert!(opened.refusals.is_empty(), "{:?}", opened.refusals);
    assert!(opened.parts.is_empty(), "{:?}", opened.parts);
    Ok(())
}

fn log_fragment(entries: &[(u32, u32)], next: Option<Chunk>) -> Vec<u8> {
    let mut log: Vec<u8> = entries
        .iter()
        .flat_map(|(list, nodes)| [*list, *nodes])
        .flat_map(u32::to_le_bytes)
        .collect();
    let nowhere = Chunk {
        start: usize::MAX,
        length: 0,
    };
    log.extend(next.unwrap_or(nowhere).bytes());
    log
}

const VALUES: [[u8; 64]; 3] = [[b'a'; 64], [b'b'; 64], [b'c'; 64]];

fn a_list_in_two_fragments(commits: &[u32]) -> Vec<u8> {
    let mut disk = Disk::new();
    let nodes = VALUES.map(|value| object_node(disk.properties(&value)));
    let [first, second, third] = nodes;
    let rest = disk.holding(&list_fragment(
        ROOT_LIST,
        1,
        &[second, third].concat(),
        None,
    ));
    let root = disk.holding(&list_fragment(
        ROOT_LIST,
        0,
        &first,
        Some((rest.start, rest.length)),
    ));
    disk.rooted_at(root);
    let mut next = None;
    for committed in commits.iter().rev() {
        let entries = [(ROOT_LIST, *committed), (END_OF_A_TRANSACTION, 0)];
        next = Some(disk.holding(&log_fragment(&entries, next)));
    }
    if let Some(log) = next {
        disk.logged(short(commits.len()), log);
    }
    disk.finished()
}

#[test]
fn a_list_is_read_as_far_as_the_log_last_committed_it_across_its_fragments()
-> Result<(), ModuleError> {
    for (commits, read) in [
        (vec![], 3),
        (vec![1], 1),
        (vec![2], 2),
        (vec![3], 3),
        (vec![1, 2], 2),
        (vec![3, 1], 1),
    ] {
        let file = a_list_in_two_fragments(&commits);
        let opened = opened(&file)?;
        let expected: Vec<Window> = VALUES
            .iter()
            .take(read)
            .map(|value| window_of(value, &file))
            .collect();
        assert_eq!(
            opened.by_debar_alone(),
            expected.iter().collect::<Vec<_>>(),
            "{commits:?}"
        );
        assert!(
            opened.refusals.is_empty(),
            "{commits:?}: {:?}",
            opened.refusals
        );
    }
    Ok(())
}

fn disk_of_nodes(nodes: &[u8]) -> Disk {
    let mut disk = Disk::new();
    disk.root_list(nodes);
    disk
}

#[test]
fn damage_in_a_disk_section_is_named_wherever_it_lies() -> Result<(), ModuleError> {
    let mut log_past_the_end = disk_of_nodes(&[]);
    log_past_the_end.logged(
        1,
        Chunk {
            start: DISK_HEADER_BYTES,
            length: 4096,
        },
    );
    let past_its_fragment = (0x001u32 | 4096 << 10 | 1 << 31).to_le_bytes();
    let shorter_than_its_header = (0x001u32 | 3 << 10 | 1 << 31).to_le_bytes();
    let sound = disk_of_nodes(&[]).finished();
    let refusals = opened(&sound)?.refusals;
    assert!(refusals.is_empty(), "{refusals:?}");
    let mut shorter_than_it_says = sound;
    put(
        &mut shorter_than_it_says,
        EXPECTED_LENGTH_AT,
        &4096u64.to_le_bytes(),
    );
    for (case, file) in [
        ("log past the end", log_past_the_end.finished()),
        (
            "node past its fragment",
            disk_of_nodes(&past_its_fragment).finished(),
        ),
        (
            "node shorter than its header",
            disk_of_nodes(&shorter_than_its_header).finished(),
        ),
        ("shorter than it says", shorter_than_it_says),
    ] {
        assert!(opened(&file)?.names(Limit::DamagedStructure), "{case}");
    }
    let keyed = disk_of_nodes(&node(ENCRYPTION_KEY, REFERS_TO_DATA, 0, 0, &[]));
    assert!(opened(&keyed.finished())?.names(Limit::Encrypted));
    Ok(())
}

#[test]
fn the_whole_of_an_eight_byte_start_or_length_counts() -> Result<(), ModuleError> {
    const ABOVE_FOUR_GIB: u64 = 1 << 32;
    for (start_form, length_form, more_start, more_length) in
        [(0, 0, ABOVE_FOUR_GIB, 0), (1, 1, 0, ABOVE_FOUR_GIB)]
    {
        let mut disk = Disk::new();
        let chunk = disk.properties(&[b'v'; 64]);
        disk.root_list(&node_in_forms(
            start_form,
            length_form,
            number(chunk.start) + more_start,
            number(chunk.length) + more_length,
        ));
        let opened = opened(&disk.finished())?;
        assert!(
            opened.names(Limit::DamagedStructure),
            "start form {start_form}, length form {length_form}"
        );
    }
    Ok(())
}

#[test]
fn what_follows_the_header_is_past_an_expected_end_inside_it() -> Result<(), ModuleError> {
    let mut disk = Disk::new();
    let after_the_header = [b'h'; 80];
    disk.holding(&after_the_header);
    let mut file = disk.finished();
    put(&mut file, EXPECTED_LENGTH_AT, &0u64.to_le_bytes());
    let opened = opened(&file)?;
    assert_eq!(
        opened.by_debar_alone(),
        [&window_of(&after_the_header, &file)]
    );
    Ok(())
}

fn a_chain_of_empty_fragments(fragments: usize, followed: bool) -> Vec<u8> {
    let mut disk = Disk::new();
    let first = disk.next_place();
    let step = FRAGMENT_BYTES.next_multiple_of(8);
    for at in 0..fragments {
        let next = (at + 1 < fragments && (followed || at > 0))
            .then_some((first + step * (at + 1), FRAGMENT_BYTES));
        disk.holding(&list_fragment(ROOT_LIST, 0, &[], next));
    }
    disk.rooted_at(Chunk {
        start: first,
        length: FRAGMENT_BYTES,
    });
    disk.finished()
}

#[test]
fn each_fragment_of_a_list_is_charged_for() -> Result<(), ModuleError> {
    const FRAGMENTS: usize = 512;
    let all = opened(&a_chain_of_empty_fragments(FRAGMENTS, true))?;
    let first_alone = opened(&a_chain_of_empty_fragments(FRAGMENTS, false))?;
    let for_the_others = all
        .units_beyond_the_reference
        .saturating_sub(first_alone.units_beyond_the_reference);
    let least = number(FRAGMENTS - 1)
        .saturating_mul(UNITS_FOR_A_FRAGMENT + UNITS_FOR_THE_FIELDS_OF_A_FRAGMENT);
    assert!(for_the_others >= least, "{for_the_others} units, {least}");
    Ok(())
}

#[test]
fn properties_that_do_not_read_are_held_whole_and_slack_after_them_is_held()
-> Result<(), ModuleError> {
    let unreadable = [0xab; 32];
    let mut disk = Disk::new();
    let chunk = disk.holding(&unreadable);
    disk.root_list(&object_node(chunk));
    let file = disk.finished();
    assert_eq!(
        opened(&file)?.by_debar_alone(),
        [&window_of(&unreadable, &file)]
    );

    let slack = b"slack after the properties";
    let file = attached_with(|made, written| {
        if made.id == id(ATTACHED) {
            written.properties.extend_from_slice(slack);
        }
    });
    let opened = opened(&file)?;
    assert_eq!(opened.by_debar_alone(), [&window_of(slack, &file)]);
    Ok(())
}

#[test]
fn file_data_on_a_disk_is_taken_as_long_as_it_says_it_is() -> Result<(), ModuleError> {
    for length in 1..=9 {
        let contents = vec![b'n'; length];
        let file = section_on_disk(&[&contents]).bytes;
        let opened = opened(&file)?;
        assert_eq!(
            opened.parts,
            [(window_of(&contents, &file), FoundBy::TheReference)],
            "{length}"
        );
        assert!(
            opened.refusals.is_empty(),
            "{length}: {:?}",
            opened.refusals
        );
    }
    let made = section_on_disk(&[ATTACHED_FILE]);
    let data_at = window_of(ATTACHED_FILE, &made.bytes).offset;
    let mut above_four_gib = made.bytes.clone();
    put(&mut above_four_gib, data_at - 16, &[1]);
    let footer_at = (data_at + ATTACHED_FILE.len()).next_multiple_of(8);
    let mut without_its_footer = made.bytes;
    put(&mut without_its_footer, footer_at, &[0; 16]);
    for (case, file) in [
        ("above 4 GiB", above_four_gib),
        ("without its footer", without_its_footer),
    ] {
        let opened = opened(&file)?;
        assert_eq!(
            opened.by_the_reference(),
            [&window_of(ATTACHED_FILE, &file)],
            "{case}"
        );
        assert!(opened.names(Limit::DamagedStructure), "{case}");
    }
    Ok(())
}

#[test]
fn file_data_is_taken_where_it_ends_with_the_file_and_not_inside_other_file_data()
-> Result<(), ModuleError> {
    let inner = file_data_object(b"inner");
    let file = section_on_disk(&[&inner]).bytes;
    assert_eq!(
        opened(&file)?.parts,
        [(window_of(&inner, &file), FoundBy::TheReference)]
    );

    let mut disk = Disk::new();
    let object = file_data_object(ATTACHED_FILE);
    disk.holding(&object);
    let mut file = disk.finished();
    let end = place_of(ATTACHED_FILE, &file) + ATTACHED_FILE.len();
    file.truncate(end);
    put(&mut file, EXPECTED_LENGTH_AT, &number(end).to_le_bytes());
    assert_eq!(
        opened(&file)?.by_the_reference(),
        [&window_of(ATTACHED_FILE, &file)]
    );
    Ok(())
}

fn attachments(files: &[&[u8]]) -> (Vec<Made>, Vec<Id>) {
    let mut objects = Vec::new();
    let mut named = Vec::new();
    for (at, contents) in files.iter().enumerate() {
        objects.extend(attachment(ATTACHED + 2 * at, "a", contents));
        named.push(id(ATTACHED + 2 * at));
    }
    (objects, named)
}

fn one_page(mut objects: Vec<Made>, contents: Vec<Id>) -> Package {
    objects.extend([
        outline(OUTLINE, vec![id(PARAGRAPH)]),
        outline_element(PARAGRAPH, contents, Vec::new()),
        author(AUTHOR),
    ]);
    section_of(vec![page(0, vec![id(OUTLINE)], objects)])
}

fn one_file() -> Package {
    let (objects, named) = attachments(&[ATTACHED_FILE]);
    one_page(objects, named)
}

fn page_objects(package: &Package) -> &[Made] {
    package
        .pages
        .first()
        .map_or(&[], |page: &Space| page.objects.as_slice())
}

fn blob_beside(objects: &[Made]) -> impl Fn(Id) -> Id {
    move |wanted| {
        objects
            .iter()
            .position(|object| object.id == wanted)
            .map_or_else(Id::default, |at| id(FIRST_BLOB_ELEMENT + at))
    }
}

fn group_of_the_page(package: &Package, change: impl Fn(&Made, &mut Written)) -> Vec<u8> {
    let objects = page_objects(package);
    group_written(objects, blob_beside(objects), change)
}

fn element_of(of: Id, kind: u64, body: &[u8]) -> Vec<u8> {
    let mut element = Stream::default();
    element.element(of, kind, body);
    element.0
}

fn blob_body(contents: &[u8], length: &[u8]) -> Vec<u8> {
    let mut body = Stream::default();
    body.start(0x02, false, length.len() + contents.len());
    body.0.extend_from_slice(length);
    body.0.extend_from_slice(contents);
    body.0
}

fn blob_element(of: Id, contents: &[u8]) -> Vec<u8> {
    let mut length = Stream::default();
    length.compact(number(contents.len()));
    element_of(of, 0x0a, &blob_body(contents, &length.0))
}

fn attached_with(change: impl Fn(&Made, &mut Written)) -> Vec<u8> {
    let mut package = one_file();
    let group = group_of_the_page(&package, change);
    package.elements_beside = element_of(id(PAGE_GROUP_ELEMENT), 5, &group);
    package.bytes()
}

fn encoded_id(of: Id, bytes: usize) -> Vec<u8> {
    let value = of.1.to_le_bytes();
    let [low, ..] = value;
    let mut encoded = match bytes {
        1 => vec![low << 3 | 0b100],
        2 => vec![low << 6 | 0b10_0000, (of.1 >> 2).to_le_bytes()[0]],
        3 => {
            let rest = (of.1 >> 1).to_le_bytes();
            vec![low << 7 | 0b100_0000, rest[0], rest[1]]
        }
        _ => [[0b1000_0000].as_slice(), &value].concat(),
    };
    encoded.extend(of.0);
    encoded
}

#[test]
fn an_identifier_is_the_same_however_many_bytes_write_it() -> Result<(), ModuleError> {
    for (value, forms) in [
        (19, [1, 2, 3, 5].as_slice()),
        (0x2ab, &[2, 3, 5]),
        (0x1_abcd, &[3, 5]),
        (0x89ab_cdef, &[5]),
    ] {
        for bytes in forms {
            let named = Id(identity(ADDED_BLOB), value);
            let mut package = one_file();
            let objects = page_objects(&package);
            let group = group_of(objects, |_| named);
            let mut head = encoded_id(named, *bytes);
            head.push(0);
            head.push(0x0a << 1 | 1);
            let mut length = Stream::default();
            length.compact(number(OTHER_FILE.len()));
            let mut element = Stream::default();
            element.sized(0x01, true, &head);
            element.0.extend(blob_body(OTHER_FILE, &length.0));
            element.end(0x01);
            package.elements_beside =
                [element_of(id(PAGE_GROUP_ELEMENT), 5, &group), element.0].concat();
            let file = package.bytes();
            assert_eq!(
                opened(&file)?.by_the_reference(),
                [&window_of(OTHER_FILE, &file)],
                "{value} in {bytes} bytes"
            );
        }
    }
    Ok(())
}

fn compact_of(value: u64, bytes: u32) -> Vec<u8> {
    if bytes > 8 {
        return [[0x80].as_slice(), &value.to_le_bytes()].concat();
    }
    let packed = value << bytes | 1 << (bytes - 1);
    packed
        .to_le_bytes()
        .into_iter()
        .take(usize::try_from(bytes).unwrap_or(0))
        .collect()
}

#[test]
fn a_length_is_the_same_however_many_bytes_write_it() -> Result<(), ModuleError> {
    for bytes in [1, 2, 3, 4, 5, 6, 7, 9] {
        let mut package = one_file();
        let body = blob_body(OTHER_FILE, &compact_of(number(OTHER_FILE.len()), bytes));
        package.elements_beside = element_of(id(BLOB_OF_THE_FIRST_FILE), 0x0a, &body);
        let file = package.bytes();
        assert_eq!(
            opened(&file)?.by_the_reference(),
            [&window_of(OTHER_FILE, &file)],
            "{bytes} bytes"
        );
    }
    let long = vec![b'l'; 40_000];
    let (objects, named) = attachments(&[&long]);
    let file = one_page(objects, named).bytes();
    assert_eq!(
        opened(&file)?.by_the_reference(),
        [&window_of(&long, &file)]
    );
    Ok(())
}

#[test]
fn a_serial_number_that_is_there_is_passed_over() -> Result<(), ModuleError> {
    let mut head = Stream::default();
    head.id(id(BLOB_OF_THE_FIRST_FILE));
    head.0.push(1);
    head.0.extend_from_slice(&[0xff; 24]);
    head.compact(0x0a);
    let mut element = Stream::default();
    element.sized(0x01, true, &head.0);
    let mut length = Stream::default();
    length.compact(number(OTHER_FILE.len()));
    element.0.extend(blob_body(OTHER_FILE, &length.0));
    element.end(0x01);
    let mut package = one_file();
    package.elements_beside = element.0;
    let file = package.bytes();
    assert_eq!(
        opened(&file)?.by_the_reference(),
        [&window_of(OTHER_FILE, &file)]
    );
    Ok(())
}

fn mapping(kind: u32, ids: &[Id]) -> Vec<u8> {
    let mut entry = Stream::default();
    for named in ids {
        entry.id(*named);
    }
    entry.0.push(0);
    let mut index = Stream::default();
    index.sized(kind, false, &entry.0);
    index.0
}

fn two_pages_of_which_the_series_names_the_first() -> (Package, usize) {
    let pages: Vec<Space> = [ATTACHED_FILE, OTHER_FILE]
        .iter()
        .enumerate()
        .map(|(at, contents)| {
            let (mut objects, named) = attachments(&[contents]);
            objects.extend([
                outline(OUTLINE, vec![id(PARAGRAPH)]),
                outline_element(PARAGRAPH, named, Vec::new()),
                author(AUTHOR),
            ]);
            page(at, vec![id(OUTLINE)], objects)
        })
        .collect();
    let first_cell = pages.first().map(|page| page.cell);
    let of_the_first = pages.first().map_or(0, |page| page.objects.len());
    let mut package = section_of(pages);
    if let Some((_, Value::Spaces(named))) = package
        .section
        .objects
        .last_mut()
        .and_then(|series| series.properties.last_mut())
    {
        *named = first_cell.into_iter().collect();
    }
    (package, FIRST_BLOB_ELEMENT + of_the_first)
}

#[test]
fn what_is_named_twice_is_read_as_it_was_named_last() -> Result<(), ModuleError> {
    let mut element = one_file();
    element.elements_beside = blob_element(id(BLOB_OF_THE_FIRST_FILE), OTHER_FILE);

    let (mut cell, second_manifest) = two_pages_of_which_the_series_names_the_first();
    cell.more_mappings = mapping(0x0e, &[id(1), id(PAGE_CELL), id(second_manifest)]);

    let (mut revision, second_manifest) = two_pages_of_which_the_series_names_the_first();
    let second_revision_element = second_manifest + 2;
    revision.more_mappings = mapping(0x0d, &[id(PAGE_REVISION), id(second_revision_element)]);

    for (case, package) in [
        ("an element", element),
        ("a cell", cell),
        ("a revision", revision),
    ] {
        let file = package.bytes();
        assert_eq!(
            opened(&file)?.by_the_reference(),
            [&window_of(OTHER_FILE, &file)],
            "{case}"
        );
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum TheReference {
    ReadsThePackage,
    SearchesForMarks,
    HasNoAnswer,
}

fn marked_after_the_end(mut package: Package) -> Vec<u8> {
    package.after = file_data_object(MARKED_AFTER_THE_END);
    package.bytes()
}

fn assert_read_as(
    case: &str,
    file: &[u8],
    read: TheReference,
    attached: &[u8],
) -> Result<(), ModuleError> {
    let opened = opened(file)?;
    let marked = window_of(MARKED_AFTER_THE_END, file);
    let attached = window_of(attached, file);
    let (by_the_reference, beside) = match read {
        TheReference::ReadsThePackage => (vec![&attached], None),
        TheReference::SearchesForMarks => (vec![&marked], Some(&attached)),
        TheReference::HasNoAnswer => (Vec::new(), Some(&attached)),
    };
    assert_eq!(opened.by_the_reference(), by_the_reference, "{case}");
    if let Some(attached) = beside {
        assert!(opened.by_debar_alone().contains(&attached), "{case}");
    }
    Ok(())
}

fn revision_manifest(base: Id, groups: &[Id]) -> Vec<u8> {
    let mut ids = Stream::default();
    ids.id(id(PAGE_REVISION));
    ids.id(base);
    let mut body = Stream::default();
    body.sized(0x1a, false, &ids.0);
    for (role, root) in [(1, PAGE_CONTENT), (2, PAGE_METADATA)] {
        let mut declared = Stream::default();
        declared.id(Id(ROOT_ROLE, role));
        declared.id(id(root));
        body.sized(0x0a, false, &declared.0);
    }
    for group in groups {
        let mut referred = Stream::default();
        referred.id(*group);
        body.sized(0x19, false, &referred.0);
    }
    element_of(id(PAGE_REVISION_ELEMENT), 4, &body.0)
}

fn group_declaring_only_a_kind(of: Id) -> Vec<u8> {
    let mut declared = Stream::default();
    declared.id(of);
    for value in [4, 4, 0, 0] {
        declared.compact(value);
    }
    let mut declarations = Stream::default();
    declarations.sized(0x18, false, &declared.0);
    let mut body = Stream::default();
    body.compact(0);
    body.compact(0);
    body.item(&0x0008_0036u32.to_le_bytes());
    let mut data = Stream::default();
    data.sized(0x16, false, &body.0);
    let mut group = Stream::default();
    for (kind, contents) in [(0x1d, declarations), (0x1e, data)] {
        group.start(u32::from(kind), true, 0);
        group.0.extend(contents.0);
        group.end(kind);
    }
    group.0
}

#[test]
fn an_object_two_groups_declare_is_taken_from_the_first() -> Result<(), ModuleError> {
    let mut package = one_file();
    let container = Made {
        data: Data::Blob(OTHER_FILE.to_vec()),
        ..Made::new(id(ATTACHED + 1), 0x0008_0036, Vec::new())
    };
    let group = group_of(&[container], |_| id(ADDED_BLOB));
    package.elements_beside = [
        revision_manifest(Id::default(), &[id(PAGE_GROUP_ELEMENT), id(ADDED_GROUP)]),
        element_of(id(ADDED_GROUP), 5, &group),
        blob_element(id(ADDED_BLOB), OTHER_FILE),
    ]
    .concat();
    assert_read_as(
        "two groups",
        &marked_after_the_end(package),
        TheReference::ReadsThePackage,
        ATTACHED_FILE,
    )
}

#[test]
fn a_revision_two_cells_share_is_read_for_each_of_them() -> Result<(), ModuleError> {
    let mut package = one_file();
    package.elements_beside = [
        revision_manifest(Id::default(), &[id(PAGE_GROUP_ELEMENT), id(ADDED_GROUP)]),
        element_of(
            id(ADDED_GROUP),
            5,
            &group_declaring_only_a_kind(id(ATTACHED + 1)),
        ),
    ]
    .concat();
    package.more_mappings = mapping(0x0e, &[id(1), id(ADDED_GROUP), id(PAGE_MANIFEST_ELEMENT)]);
    assert_read_as(
        "a shared revision",
        &marked_after_the_end(package),
        TheReference::ReadsThePackage,
        ATTACHED_FILE,
    )?;

    let file = pages_sharing_a_page(8, 4, ATTACHED_FILE);
    assert_eq!(
        opened(&file)?.by_the_reference(),
        [&window_of(ATTACHED_FILE, &file)]
    );
    Ok(())
}

#[test]
fn a_revision_built_on_itself_leaves_the_reference_without_an_answer() -> Result<(), ModuleError> {
    let mut package = one_file();
    package.elements_beside = revision_manifest(id(PAGE_REVISION), &[id(PAGE_GROUP_ELEMENT)]);
    assert_read_as(
        "a loop of revisions",
        &marked_after_the_end(package),
        TheReference::HasNoAnswer,
        ATTACHED_FILE,
    )
}

#[test]
fn a_group_that_is_not_as_the_format_has_it_gives_up_the_package_reading() -> Result<(), ModuleError>
{
    let more_referred_to = attached_with(|made, written| {
        if made.id == id(ATTACHED + 1) {
            written.referred.objects.push(id(ATTACHED));
        }
    });
    let mut package = one_file();
    package.after = file_data_object(MARKED_AFTER_THE_END);
    package.elements_beside = element_of(
        id(PAGE_GROUP_ELEMENT),
        5,
        &group_of_the_page(&package, |_, _| {}),
    );
    let slack = b"data no declaration names";
    let mut undeclared = Stream::default();
    undeclared.compact(0);
    undeclared.compact(0);
    undeclared.item(slack);
    let mut extra = Stream::default();
    extra.sized(0x16, false, &undeclared.0);
    let mut group = group_of_the_page(&package, |_, _| {});
    let end_of_the_data = group.len() - 1;
    group.splice(end_of_the_data..end_of_the_data, extra.0);
    package.elements_beside = element_of(id(PAGE_GROUP_ELEMENT), 5, &group);
    let more_data = package.bytes();

    assert_read_as(
        "data no declaration names",
        &more_data,
        TheReference::SearchesForMarks,
        ATTACHED_FILE,
    )?;
    assert!(
        opened(&more_data)?
            .by_debar_alone()
            .contains(&&window_of(slack, &more_data))
    );

    let mut more_referred_to = more_referred_to;
    more_referred_to.extend(file_data_object(MARKED_AFTER_THE_END));
    assert_read_as(
        "more referred to than the properties count",
        &more_referred_to,
        TheReference::SearchesForMarks,
        ATTACHED_FILE,
    )
}

#[test]
fn slack_after_the_kind_of_an_object_is_held() -> Result<(), ModuleError> {
    let slack = b"slack after the kind";
    let file = attached_with(|made, written| {
        if made.id == id(ATTACHED) {
            written.kind.extend_from_slice(slack);
        }
    });
    let opened = opened(&file)?;
    assert_eq!(
        opened.by_the_reference(),
        [&window_of(ATTACHED_FILE, &file)]
    );
    assert_eq!(opened.by_debar_alone(), [&window_of(slack, &file)]);
    Ok(())
}

#[test]
fn an_object_that_refers_to_a_context_is_read() -> Result<(), ModuleError> {
    let context = id(0x9200);
    let mut package = one_file();
    if let Some(page) = package.pages.first_mut() {
        page.objects
            .push(Made::new(context, 0x0012_0001, Vec::new()));
    }
    let group = group_of_the_page(&package, |made, written| {
        if made.id == context {
            let no_objects = 0u32;
            let no_spaces_but_contexts = 1u32 << 30;
            let one_context = 1u32;
            let compact = 1u32;
            written.properties = [no_objects, no_spaces_but_contexts, one_context, compact]
                .into_iter()
                .flat_map(u32::to_le_bytes)
                .chain(0u16.to_le_bytes())
                .collect();
            written.referred.spaces = vec![(context, id(PAGE_CELL))];
        }
    });
    package.elements_beside = element_of(id(PAGE_GROUP_ELEMENT), 5, &group);
    assert_read_as(
        "a context",
        &marked_after_the_end(package),
        TheReference::ReadsThePackage,
        ATTACHED_FILE,
    )
}

#[test]
fn a_schema_other_than_a_sections_gives_up_the_package_reading() -> Result<(), ModuleError> {
    let mut file = marked_after_the_end(one_file());
    let at = file
        .windows(CELL_SCHEMA.len())
        .rposition(|window| window == CELL_SCHEMA)
        .unwrap_or(usize::MAX);
    put(&mut file, at, &[0]);
    assert_read_as(
        "another schema",
        &file,
        TheReference::SearchesForMarks,
        ATTACHED_FILE,
    )
}

#[test]
fn a_page_that_is_the_cell_of_the_header_gives_up_the_package_reading() -> Result<(), ModuleError> {
    let mut package = one_file();
    if let Some(manifest) = package
        .pages
        .first_mut()
        .and_then(|page| page.objects.first_mut())
    {
        manifest.properties.extend(header_properties());
    }
    let mut file = marked_after_the_end(package);
    let root = place_of(&HEADER_CELL_ROOT, &file);
    let named = root + place_of(&identity(2), file.get(root..).unwrap_or_default());
    put(&mut file, named, &identity(PAGE_CELL));
    assert_read_as(
        "the header as a page",
        &file,
        TheReference::SearchesForMarks,
        ATTACHED_FILE,
    )
}

fn rich_text(text_of_it: Value, more: Vec<(u32, Value)>) -> Made {
    let mut properties = vec![
        (0x1d7a, Value::U32(1)),
        (0x342c, Value::Object(id(STYLE))),
        (0x1c22, text_of_it),
    ];
    properties.extend(more);
    Made::new(id(RICH_TEXT), 0x0006_000e, properties)
}

fn paragraph_with(rich: Made, style: Vec<(u32, Value)>, beside: &[Id]) -> Vec<u8> {
    let (mut objects, mut named) = attachments(&[ATTACHED_FILE]);
    objects.extend([rich, Made::new(id(STYLE), 0x0012_004d, style)]);
    named.push(id(RICH_TEXT));
    named.extend_from_slice(beside);
    marked_after_the_end(one_page(objects, named))
}

fn units(characters: &[u16]) -> Value {
    Value::Bytes(
        characters
            .iter()
            .flat_map(|unit| unit.to_le_bytes())
            .collect(),
    )
}

#[test]
fn half_a_pair_in_a_text_leaves_the_reference_without_an_answer() -> Result<(), ModuleError> {
    for (case, written, read) in [
        (
            "a pair",
            units(&[0xd800, 0xdc00]),
            TheReference::ReadsThePackage,
        ),
        (
            "half at the end",
            units(&[0xd800]),
            TheReference::HasNoAnswer,
        ),
    ] {
        let file = paragraph_with(rich_text(written, Vec::new()), Vec::new(), &[]);
        assert_read_as(case, &file, read, ATTACHED_FILE)?;
    }
    Ok(())
}

#[test]
fn a_property_written_twice_is_the_one_written_last() -> Result<(), ModuleError> {
    for (case, first, last, read) in [
        (
            "bad then good",
            units(&[0xd800]),
            text("good"),
            TheReference::ReadsThePackage,
        ),
        (
            "good then bad",
            text("good"),
            units(&[0xd800]),
            TheReference::HasNoAnswer,
        ),
    ] {
        let rich = rich_text(first, vec![(0x1c22, last)]);
        let file = paragraph_with(rich, Vec::new(), &[]);
        assert_read_as(case, &file, read, ATTACHED_FILE)?;
    }
    Ok(())
}

#[test]
fn what_is_checked_first_decides_how_the_package_reading_is_given_up() -> Result<(), ModuleError> {
    let nothing_there = id(0x777);
    let halved = rich_text(units(&[0xd800]), Vec::new());
    let file = paragraph_with(halved.clone(), Vec::new(), &[nothing_there]);
    assert_read_as(
        "half a pair first",
        &file,
        TheReference::HasNoAnswer,
        ATTACHED_FILE,
    )?;
    let (mut objects, named) = attachments(&[ATTACHED_FILE]);
    objects.extend([halved, Made::new(id(STYLE), 0x0012_004d, Vec::new())]);
    let contents = [named, vec![nothing_there, id(RICH_TEXT)]].concat();
    assert_read_as(
        "a missing object first",
        &marked_after_the_end(one_page(objects, contents)),
        TheReference::SearchesForMarks,
        ATTACHED_FILE,
    )
}

#[test]
fn a_space_in_ink_needs_its_width_and_its_height() -> Result<(), ModuleError> {
    let width = (0x1c27, Value::U32(1));
    let height = (0x1c28, Value::U32(1));
    for (case, measures, read) in [
        (
            "both",
            vec![width.clone(), height.clone()],
            TheReference::ReadsThePackage,
        ),
        ("width alone", vec![width], TheReference::SearchesForMarks),
        ("height alone", vec![height], TheReference::SearchesForMarks),
    ] {
        let runs = vec![
            (0x1e13, Value::Objects(vec![id(STYLE)])),
            (0x3499, Value::Sets(0, vec![measures])),
        ];
        let space_in_ink = vec![
            (0x1e22, Value::Bool(true)),
            (0x3457, Value::U32(0x0002_0026)),
        ];
        let file = paragraph_with(rich_text(text(" "), runs), space_in_ink, &[]);
        assert_read_as(case, &file, read, ATTACHED_FILE)?;
    }
    Ok(())
}

#[test]
fn an_element_below_itself_leaves_the_reference_without_an_answer() -> Result<(), ModuleError> {
    let (mut objects, named) = attachments(&[ATTACHED_FILE]);
    objects.extend([
        outline(OUTLINE, vec![id(PARAGRAPH)]),
        outline_element(PARAGRAPH, named, vec![id(PARAGRAPH)]),
        author(AUTHOR),
    ]);
    let package = section_of(vec![page(0, vec![id(OUTLINE)], objects)]);
    assert_read_as(
        "a loop of elements",
        &marked_after_the_end(package),
        TheReference::HasNoAnswer,
        ATTACHED_FILE,
    )
}

#[test]
fn an_attached_file_without_its_data_gives_up_the_package_reading() -> Result<(), ModuleError> {
    let (mut objects, named) = attachments(&[ATTACHED_FILE, OTHER_FILE]);
    if let Some(container) = objects.last_mut() {
        container.data = Data::NotHeldApart;
    }
    assert_read_as(
        "a container without data",
        &marked_after_the_end(one_page(objects, named)),
        TheReference::SearchesForMarks,
        ATTACHED_FILE,
    )
}

#[test]
fn references_in_nested_sets_are_counted_once_for_each_property() -> Result<(), ModuleError> {
    let (mut objects, _) = attachments(&[THIRD_FILE, OTHER_FILE, ATTACHED_FILE]);
    let [first, meant, last] = [ATTACHED + 1, ATTACHED + 3, ATTACHED + 5].map(id);
    let nested = vec![(5, Value::Object(first)), (5, Value::Object(meant))];
    if let Some(file) = objects.first_mut() {
        file.properties = vec![
            (0x1d7a, Value::U32(1)),
            (0x2222, Value::Sets(0, vec![nested])),
            (0x1d9b, Value::Object(last)),
            (0x1d9c, text("a")),
        ];
    }
    let file = one_page(objects, vec![id(ATTACHED)]).bytes();
    assert_eq!(
        opened(&file)?.by_the_reference(),
        [&window_of(OTHER_FILE, &file)]
    );
    Ok(())
}

fn telling_how_often_objects_change(section: &[u8], how_often: u64) -> Vec<u8> {
    const END_OF_THE_DECLARATIONS_AND_START_OF_THE_DATA: [u8; 3] = [0x75, 0xf4, 0x00];
    let mut told = Stream::default();
    told.start_long(0x79, true, 0);
    told.start_long(0x78, false, 1);
    told.compact(how_often);
    told.0.extend_from_slice(&[0xe7, 0x01]);
    let mut file = Vec::new();
    let mut left = section;
    while let Some(at) = left
        .windows(END_OF_THE_DECLARATIONS_AND_START_OF_THE_DATA.len())
        .position(|window| window == END_OF_THE_DECLARATIONS_AND_START_OF_THE_DATA)
    {
        let (before, after) = left.split_at(at + 1);
        file.extend_from_slice(before);
        file.extend_from_slice(&told.0);
        left = after;
    }
    file.extend_from_slice(left);
    file
}

#[test]
fn how_often_objects_change_is_read_past_and_more_than_four_times_has_no_answer()
-> Result<(), ModuleError> {
    for (how_often, read) in [
        (4, TheReference::SearchesForMarks),
        (5, TheReference::HasNoAnswer),
    ] {
        let file = telling_how_often_objects_change(&marked_after_the_end(one_file()), how_often);
        let case = format!("{how_often} times");
        assert_read_as(&case, &file, read, ATTACHED_FILE)?;
        let refusals = opened(&file)?.refusals;
        assert!(refusals.is_empty(), "{case}: {refusals:?}");
    }
    Ok(())
}

fn fragment_element(of: usize, piece: &[u8]) -> Vec<u8> {
    let mut body = Stream::default();
    body.start_long(0x6a, true, 0);
    body.id(id(of));
    for value in [number(piece.len()), 0, number(piece.len())] {
        body.compact(value);
    }
    body.0.extend_from_slice(piece);
    element_of(id(of), 6, &body.0)
}

#[test]
fn a_piece_of_a_file_is_read_past_and_read_where_the_package_is_cut() -> Result<(), ModuleError> {
    let piece = b"pc";
    let mut package = one_file();
    package.elements_beside = [
        fragment_element(0x9300, piece),
        blob_element(id(ADDED_BLOB), OTHER_FILE),
    ]
    .concat();
    let file = package.bytes();
    let whole = opened(&file)?;
    assert!(whole.names(Limit::NotBuilt));
    assert!(
        !whole.names(Limit::DamagedStructure),
        "{:?}",
        whole.refusals
    );
    for contents in [piece.as_slice(), OTHER_FILE] {
        assert!(
            whole
                .by_debar_alone()
                .contains(&&window_of(contents, &file))
        );
    }

    let mut package = one_file();
    let element = fragment_element(0x9300, piece);
    package.elements_beside.clone_from(&element);
    let mut file = package.bytes();
    let end_of_the_piece = place_of(piece, &file) + piece.len();
    file.truncate(end_of_the_piece);
    let cut = opened(&file)?;
    assert!(cut.names(Limit::NotBuilt));
    assert!(cut.names(Limit::DamagedStructure));
    let start_of_the_element = place_of(element.get(..24).unwrap_or_default(), &file);
    let rest = Window {
        offset: start_of_the_element,
        length: file.len() - start_of_the_element,
    };
    assert!(cut.by_debar_alone().contains(&&rest), "{:?}", cut.parts);
    for contents in [piece.as_slice(), ATTACHED_FILE] {
        assert!(cut.by_debar_alone().contains(&&window_of(contents, &file)));
    }
    Ok(())
}
