use crate::onenote_file::{
    Id, Object as Made, Package, ROOT_ROLE, Space, Stream, Value, Written, attachment, author,
    file_data_object, group_written, id, list_fragment, node, outline, outline_element, page,
    property_sets, section_of, section_on_disk,
};
use debar_formats::{
    BoundedMemory, ByteStore, ContextOfTheObject, DEFAULT_DEEPEST_RTF_OBJECT_DATA,
    DecoderHistoryHeld, FormatModule, Limit, ModuleContext, ModuleError, ModuleOutput,
    ONENOTE_SECTIONS, Object, Part, PartBytes, PartRole, ProducedBytesHeld, Production, Reached,
    Room, Settlement, StoreError, StoreFault, WorkBeyondTheReference,
};
use debar_image::{FoundBy, ObjectKind};
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes};
use std::rc::Rc;

pub const DISK_HEADER_BYTES: usize = 1024;
pub const TRANSACTIONS_AT: usize = 96;
pub const LOG_AT: usize = 160;
pub const ROOT_LIST_AT: usize = 172;
pub const EXPECTED_LENGTH_AT: usize = 196;
pub const ROOT_LIST: u32 = 0x10;
pub const END_OF_A_TRANSACTION: u32 = 1;
pub const OBJECT_NODE: u32 = 0x0a4;
pub const REFERS_TO_DATA: u32 = 1;
pub const FRAGMENT_BYTES: usize = 36;
pub const UNITS_FOR_A_FRAGMENT: u64 = 16;
pub const UNITS_FOR_THE_FIELDS_OF_A_FRAGMENT: u64 = 12;
pub const ZEROS_AFTER_A_CHUNK: [u8; 8] = [0; 8];

pub const PAGE_MANIFEST_ELEMENT: usize = 0x100c;
pub const PAGE_REVISION: usize = 0x100d;
pub const PAGE_REVISION_ELEMENT: usize = 0x100e;
pub const PAGE_GROUP_ELEMENT: usize = 0x100f;
pub const FIRST_BLOB_ELEMENT: usize = 0x1010;
pub const PAGE_CONTENT: usize = 0x10_000;
pub const PAGE_METADATA: usize = 0x10_001;
pub const PAGE_CELL: usize = 0x10_003;
pub const BLOB_OF_THE_FIRST_FILE: usize = FIRST_BLOB_ELEMENT + 4;
pub const ADDED_GROUP: usize = 0x9000;
pub const ADDED_BLOB: usize = 0x9001;

pub const ATTACHED: usize = 0x100;
pub const OUTLINE: usize = 0x200;
pub const PARAGRAPH: usize = 0x201;
pub const AUTHOR: usize = 0x202;
pub const RICH_TEXT: usize = 0x300;
pub const STYLE: usize = 0x301;

pub const ATTACHED_FILE: &[u8] = b"the attached file";
pub const OTHER_FILE: &[u8] = b"another file, the one meant";
pub const THIRD_FILE: &[u8] = b"a third file";
pub const MARKED_AFTER_THE_END: &[u8] = b"file data marked after the package";

pub struct Counted;

pub struct Length(u64);

pub struct BeyondTheReference(WorkMeter);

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Window {
    pub offset: usize,
    pub length: usize,
}

pub struct Opened {
    pub units: u64,
    pub parts: Vec<(Window, FoundBy)>,
    pub refusals: Vec<Reached>,
    pub units_beyond_the_reference: u64,
}

impl Opened {
    pub fn found_by(&self, wanted: FoundBy) -> Vec<&Window> {
        self.parts
            .iter()
            .filter(|(_, found_by)| *found_by == wanted)
            .map(|(window, _)| window)
            .collect()
    }

    pub fn by_the_reference(&self) -> Vec<&Window> {
        self.found_by(FoundBy::TheReference)
    }

    pub fn by_debar_alone(&self) -> Vec<&Window> {
        self.found_by(FoundBy::DebarAlone)
    }

    pub fn names(&self, limit: Limit) -> bool {
        self.refusals.contains(&Reached::BeyondTheReference(limit))
    }
}

pub fn part_of(output: ModuleOutput<'_>) -> Option<Part<'_>> {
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

pub fn opened(file: &[u8]) -> Result<Opened, ModuleError> {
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
    let object = Object::held(file.to_vec(), work.clone());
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
        units: work.spent(),
        parts,
        refusals: context.into_refusals(),
        units_beyond_the_reference: beyond.0.spent(),
    })
}

pub fn place_of(wanted: &[u8], within: &[u8]) -> usize {
    within
        .windows(wanted.len())
        .position(|window| window == wanted)
        .unwrap_or(usize::MAX)
}

pub fn window_of(wanted: &[u8], within: &[u8]) -> Window {
    Window {
        offset: place_of(wanted, within),
        length: wanted.len(),
    }
}

pub fn number(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

pub fn short(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

pub fn put(file: &mut [u8], at: usize, bytes: &[u8]) {
    for (place, byte) in file.iter_mut().skip(at).zip(bytes) {
        *place = *byte;
    }
}

#[derive(Clone, Copy)]
pub struct Chunk {
    pub start: usize,
    pub length: usize,
}

impl Chunk {
    pub fn bytes(self) -> Vec<u8> {
        [
            number(self.start).to_le_bytes().as_slice(),
            &short(self.length).to_le_bytes(),
        ]
        .concat()
    }
}

pub struct Disk(pub Vec<u8>);

impl Disk {
    pub fn new() -> Self {
        let mut header = section_on_disk(&[]).bytes;
        header.truncate(DISK_HEADER_BYTES);
        put(&mut header, TRANSACTIONS_AT, &0u32.to_le_bytes());
        Self(header)
    }

    pub fn next_place(&mut self) -> usize {
        self.0.resize(self.0.len().next_multiple_of(8), 0);
        self.0.len()
    }

    pub fn holding(&mut self, bytes: &[u8]) -> Chunk {
        let start = self.next_place();
        self.0.extend_from_slice(bytes);
        Chunk {
            start,
            length: bytes.len(),
        }
    }

    pub fn properties(&mut self, value: &[u8]) -> Chunk {
        let (mut set, _) = property_sets(&[(0x2222, Value::Bytes(value.to_vec()))]);
        set.resize(set.len().next_multiple_of(8), 0);
        let chunk = self.holding(&set);
        self.0.extend_from_slice(&ZEROS_AFTER_A_CHUNK);
        chunk
    }

    pub fn rooted_at(&mut self, root: Chunk) {
        put(&mut self.0, ROOT_LIST_AT, &root.bytes());
    }

    pub fn root_list(&mut self, nodes: &[u8]) {
        let root = self.holding(&list_fragment(ROOT_LIST, 0, nodes, None));
        self.rooted_at(root);
    }

    pub fn logged(&mut self, transactions: u32, log: Chunk) {
        put(&mut self.0, TRANSACTIONS_AT, &transactions.to_le_bytes());
        put(&mut self.0, LOG_AT, &log.bytes());
    }

    pub fn finished(mut self) -> Vec<u8> {
        let length = number(self.0.len()).to_le_bytes();
        put(&mut self.0, EXPECTED_LENGTH_AT, &length);
        self.0
    }
}

pub fn object_node(chunk: Chunk) -> Vec<u8> {
    node(OBJECT_NODE, REFERS_TO_DATA, chunk.start, chunk.length, &[])
}

pub fn log_fragment(entries: &[(u32, u32)], next: Option<Chunk>) -> Vec<u8> {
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

pub fn disk_of_nodes(nodes: &[u8]) -> Disk {
    let mut disk = Disk::new();
    disk.root_list(nodes);
    disk
}

pub fn attachments(files: &[&[u8]]) -> (Vec<Made>, Vec<Id>) {
    let mut objects = Vec::new();
    let mut named = Vec::new();
    for (at, contents) in files.iter().enumerate() {
        objects.extend(attachment(ATTACHED + 2 * at, "a", contents));
        named.push(id(ATTACHED + 2 * at));
    }
    (objects, named)
}

pub fn one_page(mut objects: Vec<Made>, contents: Vec<Id>) -> Package {
    objects.extend([
        outline(OUTLINE, vec![id(PARAGRAPH)]),
        outline_element(PARAGRAPH, contents, Vec::new()),
        author(AUTHOR),
    ]);
    section_of(vec![page(0, vec![id(OUTLINE)], objects)])
}

pub fn one_file() -> Package {
    let (objects, named) = attachments(&[ATTACHED_FILE]);
    one_page(objects, named)
}

pub fn page_objects(package: &Package) -> &[Made] {
    package
        .pages
        .first()
        .map_or(&[], |page: &Space| page.objects.as_slice())
}

pub fn blob_beside(objects: &[Made]) -> impl Fn(Id) -> Id {
    move |wanted| {
        objects
            .iter()
            .position(|object| object.id == wanted)
            .map_or_else(Id::default, |at| id(FIRST_BLOB_ELEMENT + at))
    }
}

pub fn group_of_the_page(package: &Package, change: impl Fn(&Made, &mut Written)) -> Vec<u8> {
    let objects = page_objects(package);
    group_written(objects, blob_beside(objects), change)
}

pub fn element_of(of: Id, kind: u64, body: &[u8]) -> Vec<u8> {
    let mut element = Stream::default();
    element.element(of, kind, body);
    element.0
}

pub fn blob_body(contents: &[u8], length: &[u8]) -> Vec<u8> {
    let mut body = Stream::default();
    body.start(0x02, false, length.len() + contents.len());
    body.0.extend_from_slice(length);
    body.0.extend_from_slice(contents);
    body.0
}

pub fn blob_element(of: Id, contents: &[u8]) -> Vec<u8> {
    let mut length = Stream::default();
    length.compact(number(contents.len()));
    element_of(of, 0x0a, &blob_body(contents, &length.0))
}

pub fn attached_with(change: impl Fn(&Made, &mut Written)) -> Vec<u8> {
    let mut package = one_file();
    let group = group_of_the_page(&package, change);
    package.elements_beside = element_of(id(PAGE_GROUP_ELEMENT), 5, &group);
    package.bytes()
}

pub fn mapping(kind: u32, ids: &[Id]) -> Vec<u8> {
    let mut entry = Stream::default();
    for named in ids {
        entry.id(*named);
    }
    entry.0.push(0);
    let mut index = Stream::default();
    index.sized(kind, false, &entry.0);
    index.0
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TheReference {
    ReadsThePackage,
    SearchesForMarks,
    HasNoAnswer,
}

pub fn marked_after_the_end(mut package: Package) -> Vec<u8> {
    package.after = file_data_object(MARKED_AFTER_THE_END);
    package.bytes()
}

pub fn assert_read_as(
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

pub fn revision_manifest(base: Id, groups: &[Id]) -> Vec<u8> {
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

pub fn group_declaring_only_a_kind(of: Id) -> Vec<u8> {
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

pub fn rich_text(text_of_it: Value, more: Vec<(u32, Value)>) -> Made {
    let mut properties = vec![
        (0x1d7a, Value::U32(1)),
        (0x342c, Value::Object(id(STYLE))),
        (0x1c22, text_of_it),
    ];
    properties.extend(more);
    Made::new(id(RICH_TEXT), 0x0006_000e, properties)
}

pub fn paragraph_with(rich: Made, style: Vec<(u32, Value)>, beside: &[Id]) -> Vec<u8> {
    let (mut objects, mut named) = attachments(&[ATTACHED_FILE]);
    objects.extend([rich, Made::new(id(STYLE), 0x0012_004d, style)]);
    named.push(id(RICH_TEXT));
    named.extend_from_slice(beside);
    marked_after_the_end(one_page(objects, named))
}

pub fn units(characters: &[u16]) -> Value {
    Value::Bytes(
        characters
            .iter()
            .flat_map(|unit| unit.to_le_bytes())
            .collect(),
    )
}

pub fn telling_how_often_objects_change(section: &[u8], how_often: u64) -> Vec<u8> {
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

pub fn fragment_element(of: usize, piece: &[u8]) -> Vec<u8> {
    let mut body = Stream::default();
    body.start_long(0x6a, true, 0);
    body.id(id(of));
    for value in [number(piece.len()), 0, number(piece.len())] {
        body.compact(value);
    }
    body.0.extend_from_slice(piece);
    element_of(id(of), 6, &body.0)
}
