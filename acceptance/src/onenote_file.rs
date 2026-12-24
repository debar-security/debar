#![allow(clippy::arithmetic_side_effects)]

pub const SECTION: [u8; 16] = [
    0xe4, 0x52, 0x5c, 0x7b, 0x8c, 0xd8, 0xa7, 0x4d, 0xae, 0xb1, 0x53, 0x78, 0xd0, 0x29, 0x96, 0xd3,
];
pub const FILE_DATA_HEADER: [u8; 16] = [
    0xe7, 0x16, 0xe3, 0xbd, 0x65, 0x26, 0x11, 0x45, 0xa4, 0xc4, 0x8d, 0x4d, 0x0b, 0x7a, 0x9e, 0xac,
];
pub const FILE_DATA_FOOTER: [u8; 16] = [
    0x22, 0xa7, 0xfb, 0x71, 0x79, 0x0f, 0x0b, 0x4a, 0xbb, 0x13, 0x89, 0x92, 0x56, 0x42, 0x6b, 0x24,
];
const KEPT_ON_DISK: [u8; 16] = [
    0x3f, 0xdd, 0x9a, 0x10, 0x1b, 0x91, 0xf5, 0x49, 0xa5, 0xd0, 0x17, 0x91, 0xed, 0xc8, 0xae, 0xd8,
];
const PACKAGED: [u8; 16] = [
    0x2f, 0xe9, 0x8d, 0x63, 0xd4, 0xa6, 0xc1, 0x4b, 0x9a, 0x36, 0xb3, 0xfc, 0x25, 0x11, 0xa5, 0xb7,
];
const CELL_SCHEMA: [u8; 16] = [
    0xb4, 0x7c, 0x93, 0x1f, 0x6f, 0xb2, 0x5f, 0x44, 0xb9, 0xf8, 0x17, 0xe2, 0x01, 0x60, 0xe4, 0x61,
];
const HEADER_CELL_ROOT: [u8; 16] = [
    0x9c, 0x31, 0x5a, 0x1a, 0x6b, 0xc2, 0xaa, 0x41, 0xb9, 0xc5, 0x9b, 0xd8, 0xc4, 0x4e, 0x07, 0xd4,
];
const DATA_ROOT: [u8; 16] = [
    0xb9, 0xfa, 0xde, 0x84, 0xa3, 0xaa, 0x0d, 0x4a, 0xa3, 0xa8, 0x52, 0x0c, 0x77, 0xac, 0x70, 0x73,
];
pub const ROOT_ROLE: [u8; 16] = [
    0xf8, 0x17, 0x37, 0x4a, 0x14, 0x1c, 0xe7, 0x49, 0x95, 0x26, 0x81, 0xd9, 0x42, 0xde, 0x17, 0x41,
];
const HEADER_BYTES: usize = 1024;
const LIST_MAGIC: u64 = 0xa456_7ab1_f5f7_f4c4;
const LIST_FOOTER: u64 = 0x8bc2_15c3_8233_ba4b;
const FILE_DATA_LIST_REFERENCE: u32 = 0x090;
pub const FILE_DATA_REFERENCE: u32 = 0x094;
pub const ENCRYPTION_KEY: u32 = 0x07c;
const LISTS_REFERRED_TO: u32 = 2;
const DATA_REFERRED_TO: u32 = 1;

fn length_of(bytes: &[u8]) -> u64 {
    u64::try_from(bytes.len()).unwrap_or(u64::MAX)
}

fn short(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

#[must_use]
pub fn file_data_object(contents: &[u8]) -> Vec<u8> {
    let mut object = [
        FILE_DATA_HEADER.as_slice(),
        &length_of(contents).to_le_bytes(),
        &[0; 12],
        contents,
    ]
    .concat();
    object.resize(object.len().next_multiple_of(8), 0);
    object.extend_from_slice(&FILE_DATA_FOOTER);
    object
}

#[must_use]
pub fn node(id: u32, referred_to: u32, start: usize, length: usize, body: &[u8]) -> Vec<u8> {
    let reference = [short(start).to_le_bytes(), short(length).to_le_bytes()].concat();
    let size = short(4 + reference.len() + body.len());
    let short_start = 1 << 23;
    let header = id | size << 10 | short_start | referred_to << 27 | 1 << 31;
    [header.to_le_bytes().as_slice(), &reference, body].concat()
}

#[must_use]
pub fn node_list(id: u32, nodes: &[u8]) -> Vec<u8> {
    list_fragment(id, 0, nodes, None)
}

#[must_use]
pub fn list_fragment(
    id: u32,
    sequence: u32,
    nodes: &[u8],
    next: Option<(usize, usize)>,
) -> Vec<u8> {
    let (next_start, next_length) = next.map_or((u64::MAX, 0), |(start, length)| {
        (u64::from(short(start)), short(length))
    });
    [
        LIST_MAGIC.to_le_bytes().as_slice(),
        &id.to_le_bytes(),
        &sequence.to_le_bytes(),
        nodes,
        &next_start.to_le_bytes(),
        &next_length.to_le_bytes(),
        &LIST_FOOTER.to_le_bytes(),
    ]
    .concat()
}

pub struct SectionOnDisk {
    pub bytes: Vec<u8>,
    pub file_data: Vec<std::ops::Range<usize>>,
}

#[must_use]
pub fn section_on_disk(files: &[&[u8]]) -> SectionOnDisk {
    section_on_disk_with(files, &[], &[])
}

#[must_use]
pub fn section_on_disk_with(
    files: &[&[u8]],
    deleted: &[&[u8]],
    more_nodes: &[u8],
) -> SectionOnDisk {
    let mut bytes = vec![0; HEADER_BYTES];
    let mut file_data = Vec::new();
    let mut references = Vec::new();
    for (placed, contents) in files
        .iter()
        .map(|contents| (true, contents))
        .chain(deleted.iter().map(|contents| (false, contents)))
    {
        let start = bytes.len();
        let object = file_data_object(contents);
        bytes.extend_from_slice(&object);
        let data = start.saturating_add(36);
        file_data.push(data..data.saturating_add(contents.len()));
        if placed {
            references.extend(node(
                FILE_DATA_REFERENCE,
                DATA_REFERRED_TO,
                start,
                object.len(),
                &identity(file_data.len()),
            ));
        }
    }
    let mut root_nodes = more_nodes.to_vec();
    if !files.is_empty() {
        let list = node_list(0x11, &references);
        let start = bytes.len();
        bytes.extend_from_slice(&list);
        root_nodes.extend(node(
            FILE_DATA_LIST_REFERENCE,
            LISTS_REFERRED_TO,
            start,
            list.len(),
            &[],
        ));
    }
    let committed: Vec<u8> = [[0x10, u32::MAX], [0x11, short(files.len())], [1, 0]]
        .concat()
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .chain(no_chunk())
        .collect();
    let log_at = bytes.len();
    bytes.extend_from_slice(&committed);
    let root = node_list(0x10, &root_nodes);
    let root_at = bytes.len();
    bytes.extend_from_slice(&root);
    let header = [
        SECTION.as_slice(),
        &identity(1),
        &[0; 16],
        &KEPT_ON_DISK,
        &[0x2a, 0, 0, 0].repeat(4),
        &[0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0].repeat(2),
        &1u32.to_le_bytes(),
        &[0; 12],
        &[0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0],
        &[0; 8],
        &identity(1),
        &[0; 4],
        &no_chunk(),
        &u64::from(short(log_at)).to_le_bytes(),
        &short(committed.len()).to_le_bytes(),
        &u64::from(short(root_at)).to_le_bytes(),
        &short(root.len()).to_le_bytes(),
        &no_chunk(),
        &length_of(&bytes).to_le_bytes(),
    ]
    .concat();
    bytes.splice(..header.len(), header);
    SectionOnDisk { bytes, file_data }
}

fn no_chunk() -> [u8; 12] {
    [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0]
}

#[must_use]
pub fn identity(number: usize) -> [u8; 16] {
    let mut identity = *b"debar-made-\0\0\0\0\x01";
    for (place, byte) in identity
        .iter_mut()
        .skip(11)
        .zip(short(number).to_le_bytes())
    {
        *place = byte;
    }
    identity
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Id(pub [u8; 16], pub u32);

#[must_use]
pub fn id(number: usize) -> Id {
    Id(identity(number), 1)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Nothing,
    Bool(bool),
    U8(u8),
    U16(u16),
    U32(u32),
    U64(u64),
    Bytes(Vec<u8>),
    Object(Id),
    Objects(Vec<Id>),
    Spaces(Vec<(Id, Id)>),
    Sets(u32, Vec<Vec<Property>>),
    Set(Vec<Property>),
}

pub type Property = (u32, Value);

#[must_use]
pub fn text(contents: &str) -> Value {
    Value::Bytes(
        contents
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect(),
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Data {
    NotHeldApart,
    Blob(Vec<u8>),
    NamesABlobThatIsNotThere,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Object {
    pub id: Id,
    pub kind: u32,
    pub properties: Vec<Property>,
    pub data: Data,
}

impl Object {
    #[must_use]
    pub fn new(id: Id, kind: u32, properties: Vec<Property>) -> Self {
        Self {
            id,
            kind,
            properties,
            data: Data::NotHeldApart,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Space {
    pub cell: (Id, Id),
    pub content: Option<Id>,
    pub metadata: Option<Id>,
    pub objects: Vec<Object>,
}

#[derive(Default)]
pub struct Stream(pub Vec<u8>);

impl Stream {
    pub fn start(&mut self, kind: u32, compound: bool, length: usize) {
        let compound = u32::from(compound) << 2;
        if length < 0x7f && kind < 0x40 {
            let header = compound | kind << 3 | short(length) << 9;
            self.0
                .extend_from_slice(&u16::try_from(header).unwrap_or(0).to_le_bytes());
            return;
        }
        self.start_long(kind, compound != 0, length);
    }

    pub fn start_long(&mut self, kind: u32, compound: bool, length: usize) {
        let compound = u32::from(compound) << 2;
        let short_length = short(length).min(0x7fff);
        self.0
            .extend_from_slice(&(2 | compound | kind << 3 | short_length << 17).to_le_bytes());
        if short_length == 0x7fff {
            self.compact(u64::from(short(length)));
        }
    }

    pub fn end(&mut self, kind: u8) {
        self.0.push(kind << 2 | 1);
    }

    pub fn compact(&mut self, value: u64) {
        if value == 0 {
            self.0.push(0);
            return;
        }
        let bits = 64u32.saturating_sub(value.leading_zeros());
        let bytes = bits.div_ceil(7);
        if bytes > 7 {
            self.0.push(0x80);
            self.0.extend_from_slice(&value.to_le_bytes());
            return;
        }
        let packed = value << bytes | 1 << bytes.saturating_sub(1);
        self.0.extend(
            packed
                .to_le_bytes()
                .into_iter()
                .take(usize::try_from(bytes).unwrap_or(0)),
        );
    }

    pub fn id(&mut self, id: Id) {
        if id == Id::default() {
            self.0.push(0);
            return;
        }
        if id.1 < 32 {
            self.0.push(u8::try_from(id.1 << 3 | 4).unwrap_or(0));
        } else {
            self.0.push(128);
            self.0.extend_from_slice(&id.1.to_le_bytes());
        }
        self.0.extend_from_slice(&id.0);
    }

    fn cell(&mut self, cell: (Id, Id)) {
        self.id(cell.0);
        self.id(cell.1);
    }

    pub fn sized(&mut self, kind: u32, compound: bool, body: &[u8]) {
        self.start(kind, compound, body.len());
        self.0.extend_from_slice(body);
    }

    pub fn item(&mut self, contents: &[u8]) {
        self.compact(length_of(contents));
        self.0.extend_from_slice(contents);
    }

    pub fn element(&mut self, id: Id, kind: u64, body: &[u8]) {
        let mut head = Self::default();
        head.id(id);
        head.0.push(0);
        head.compact(kind);
        self.sized(0x01, true, &head.0);
        self.0.extend_from_slice(body);
        self.end(0x01);
    }
}

pub struct Referred {
    pub objects: Vec<Id>,
    pub spaces: Vec<(Id, Id)>,
}

#[must_use]
pub fn property_sets(properties: &[Property]) -> (Vec<u8>, Referred) {
    let mut referred = Referred {
        objects: Vec::new(),
        spaces: Vec::new(),
    };
    let set = one_set(properties, &mut referred);
    let mut bytes = Vec::new();
    let spaces = !referred.spaces.is_empty();
    let flag = if spaces { 0 } else { 1 << 31 };
    for (count, flag) in [
        Some((referred.objects.len(), flag)),
        spaces.then_some((referred.spaces.len(), 0)),
    ]
    .into_iter()
    .flatten()
    {
        bytes.extend_from_slice(&(short(count) | flag).to_le_bytes());
        for number in 0..short(count) {
            bytes.extend_from_slice(&number.saturating_add(1).to_le_bytes());
        }
    }
    bytes.extend_from_slice(&set);
    (bytes, referred)
}

fn one_set(properties: &[Property], referred: &mut Referred) -> Vec<u8> {
    let mut set = u16::try_from(properties.len())
        .unwrap_or(u16::MAX)
        .to_le_bytes()
        .to_vec();
    for (property, value) in properties {
        let kind = match value {
            Value::Nothing => 0x1,
            Value::Bool(_) => 0x2,
            Value::U8(_) => 0x3,
            Value::U16(_) => 0x4,
            Value::U32(_) => 0x5,
            Value::U64(_) => 0x6,
            Value::Bytes(_) => 0x7,
            Value::Object(_) => 0x8,
            Value::Objects(_) => 0x9,
            Value::Spaces(_) => 0xb,
            Value::Sets(..) => 0x10,
            Value::Set(_) => 0x11,
        };
        let set_to = u32::from(*value == Value::Bool(true)) << 31;
        set.extend_from_slice(&(property & 0x3ff_ffff | kind << 26 | set_to).to_le_bytes());
    }
    for (_, value) in properties {
        match value {
            Value::Nothing | Value::Bool(_) => {}
            Value::U8(value) => set.push(*value),
            Value::U16(value) => set.extend_from_slice(&value.to_le_bytes()),
            Value::U32(value) => set.extend_from_slice(&value.to_le_bytes()),
            Value::U64(value) => set.extend_from_slice(&value.to_le_bytes()),
            Value::Bytes(value) => {
                set.extend_from_slice(&short(value.len()).to_le_bytes());
                set.extend_from_slice(value);
            }
            Value::Object(id) => referred.objects.push(*id),
            Value::Objects(ids) => {
                set.extend_from_slice(&short(ids.len()).to_le_bytes());
                referred.objects.extend_from_slice(ids);
            }
            Value::Spaces(cells) => {
                set.extend_from_slice(&short(cells.len()).to_le_bytes());
                referred.spaces.extend_from_slice(cells);
            }
            Value::Sets(property, sets) => {
                set.extend_from_slice(&short(sets.len()).to_le_bytes());
                set.extend_from_slice(&property.to_le_bytes());
                for nested in sets {
                    set.extend(one_set(nested, referred));
                }
            }
            Value::Set(nested) => set.extend(one_set(nested, referred)),
        }
    }
    set
}

fn references(referred: &Referred) -> Stream {
    let mut stream = Stream::default();
    stream.compact(u64::from(short(referred.objects.len())));
    for id in &referred.objects {
        stream.id(*id);
    }
    stream.compact(u64::from(short(referred.spaces.len())));
    for cell in &referred.spaces {
        stream.cell(*cell);
    }
    stream
}

fn declaration(id: Id, blob: Option<Id>, partition: u64, counts: [usize; 3]) -> Stream {
    let mut declared = Stream::default();
    declared.id(id);
    if let Some(blob) = blob {
        declared.id(blob);
    }
    declared.compact(partition);
    let [size, objects, spaces] = counts;
    for count in blob
        .is_none()
        .then_some(size)
        .into_iter()
        .chain([objects, spaces])
    {
        declared.compact(u64::from(short(count)));
    }
    declared
}

pub struct Written {
    pub kind: Vec<u8>,
    pub properties: Vec<u8>,
    pub referred: Referred,
}

#[must_use]
pub fn group_of(objects: &[Object], blob_of: impl Fn(Id) -> Id) -> Vec<u8> {
    group_written(objects, blob_of, |_, _| {})
}

#[must_use]
pub fn group_written(
    objects: &[Object],
    blob_of: impl Fn(Id) -> Id,
    change: impl Fn(&Object, &mut Written),
) -> Vec<u8> {
    let none = Referred {
        objects: Vec::new(),
        spaces: Vec::new(),
    };
    let mut declared = Stream::default();
    let mut data = Stream::default();
    for object in objects {
        let (properties, referred) = property_sets(&object.properties);
        let mut written = Written {
            kind: object.kind.to_le_bytes().to_vec(),
            properties,
            referred,
        };
        change(object, &mut written);
        let Written {
            kind,
            properties,
            referred,
        } = written;
        declared.sized(
            0x18,
            false,
            &declaration(object.id, None, 4, [kind.len(), 0, 0]).0,
        );
        let mut body = references(&none);
        body.item(&kind);
        data.sized(0x16, false, &body.0);
        let counts = [
            properties.len(),
            referred.objects.len(),
            referred.spaces.len(),
        ];
        declared.sized(0x18, false, &declaration(object.id, None, 1, counts).0);
        let mut body = references(&referred);
        body.item(&properties);
        data.sized(0x16, false, &body.0);
        if object.data != Data::NotHeldApart {
            let blob = blob_of(object.id);
            declared.sized(
                0x05,
                false,
                &declaration(object.id, Some(blob), 2, [0; 3]).0,
            );
            let mut body = references(&none);
            body.id(blob);
            data.sized(0x1c, false, &body.0);
        }
    }
    let mut group = Stream::default();
    for (kind, body) in [(0x1d, declared), (0x1e, data)] {
        group.start(u32::from(kind), true, 0);
        group.0.extend(body.0);
        group.end(kind);
    }
    group.0
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    pub header: Vec<Property>,
    pub section: Space,
    pub pages: Vec<Space>,
    pub elements_beside: Vec<u8>,
    pub more_mappings: Vec<u8>,
    pub after: Vec<u8>,
}

impl Package {
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        let header = Space {
            cell: (id(1), id(2)),
            content: None,
            metadata: None,
            objects: vec![Object::new(id(3), 0x0012_0001, self.header.clone())],
        };
        let mut elements = Stream::default();
        let mut index = Stream::default();
        let mut entry = Stream::default();
        entry.id(id(4));
        entry.0.push(0);
        index.sized(0x11, false, &entry.0);
        let mut next = 0x1000;
        for space in [&header, &self.section].into_iter().chain(&self.pages) {
            let [manifest, revision, revision_at, group] = [0, 1, 2, 3].map(|more| id(next + more));
            next += 4;
            let blobs = next;
            next += space.objects.len();
            let blob_of = |wanted: Id| {
                space
                    .objects
                    .iter()
                    .position(|object| object.id == wanted)
                    .map_or(Id::default(), |at| id(blobs + at))
            };
            for object in &space.objects {
                if let Data::Blob(contents) = &object.data {
                    let mut blob = Stream::default();
                    let mut item = Stream::default();
                    item.compact(length_of(contents));
                    blob.start(0x02, false, item.0.len() + contents.len());
                    blob.0.extend(item.0);
                    blob.0.extend_from_slice(contents);
                    elements.element(blob_of(object.id), 0x0a, &blob.0);
                }
            }
            elements.element(group, 5, &group_of(&space.objects, blob_of));
            let mut body = Stream::default();
            let mut ids = Stream::default();
            ids.id(revision);
            ids.id(Id::default());
            body.sized(0x1a, false, &ids.0);
            for (role, root) in [(1, space.content), (2, space.metadata)] {
                if let Some(root) = root {
                    let mut declared = Stream::default();
                    declared.id(Id(ROOT_ROLE, role));
                    declared.id(root);
                    body.sized(0x0a, false, &declared.0);
                }
            }
            let mut referred = Stream::default();
            referred.id(group);
            body.sized(0x19, false, &referred.0);
            elements.element(revision_at, 4, &body.0);
            let mut body = Stream::default();
            let mut current = Stream::default();
            current.id(revision);
            body.sized(0x0b, false, &current.0);
            elements.element(manifest, 3, &body.0);
            let mut entry = Stream::default();
            entry.cell(space.cell);
            entry.id(manifest);
            entry.0.push(0);
            index.sized(0x0e, false, &entry.0);
            let mut entry = Stream::default();
            entry.id(revision);
            entry.id(revision_at);
            entry.0.push(0);
            index.sized(0x0d, false, &entry.0);
        }
        let mut manifest = Stream::default();
        manifest.sized(0x0c, false, &CELL_SCHEMA);
        for (root, cell) in [
            (Id(HEADER_CELL_ROOT, 1), header.cell),
            (Id(DATA_ROOT, 2), self.section.cell),
        ] {
            let mut declared = Stream::default();
            declared.id(root);
            declared.cell(cell);
            manifest.sized(0x07, false, &declared.0);
        }
        elements.element(id(4), 2, &manifest.0);
        index.0.extend_from_slice(&self.more_mappings);
        elements.element(id(5), 1, &index.0);
        elements.0.extend_from_slice(&self.elements_beside);
        packaged(&elements.0, &self.after)
    }
}

#[must_use]
pub fn packaged(elements: &[u8], after: &[u8]) -> Vec<u8> {
    let mut stream = Stream(
        [
            SECTION.as_slice(),
            &identity(1),
            &identity(1),
            &PACKAGED,
            &[0; 4],
        ]
        .concat(),
    );
    let mut opening = Stream::default();
    opening.id(id(5));
    opening.0.extend_from_slice(&CELL_SCHEMA);
    stream.start_long(0x7a, true, opening.0.len());
    stream.0.extend(opening.0);
    stream.start(0x15, true, 1);
    stream.0.push(0);
    stream.0.extend_from_slice(elements);
    stream.end(0x15);
    stream.0.extend_from_slice(&[0xeb, 0x01]);
    stream.0.extend_from_slice(after);
    stream.0
}

const LAST_MODIFIED: Property = (0x1d7a, Value::U32(1));

#[must_use]
pub fn header_properties() -> Vec<Property> {
    vec![
        (0x1d94, Value::Bytes(identity(1).to_vec())),
        (0x1d95, Value::Bytes(identity(1).to_vec())),
        (0x1d99, Value::U32(1)),
        (0x1d93, Value::U32(1)),
    ]
}

#[must_use]
pub fn attachment(first: usize, name: &str, contents: &[u8]) -> [Object; 2] {
    let container = id(first + 1);
    [
        Object::new(
            id(first),
            0x0006_0035,
            vec![
                LAST_MODIFIED,
                (0x1d9b, Value::Object(container)),
                (0x1d9c, text(name)),
            ],
        ),
        Object {
            data: Data::Blob(contents.to_vec()),
            ..Object::new(container, 0x0008_0036, vec![(0x3424, text("bin"))])
        },
    ]
}

#[must_use]
pub fn image(first: usize, contents: &[u8]) -> [Object; 2] {
    let container = id(first + 1);
    [
        Object::new(
            id(first),
            0x0006_0011,
            vec![LAST_MODIFIED, (0x1c3f, Value::Object(container))],
        ),
        Object {
            data: Data::Blob(contents.to_vec()),
            ..Object::new(container, 0x0008_0039, vec![(0x3424, text("png"))])
        },
    ]
}

#[must_use]
pub fn outline_element(this: usize, contents: Vec<Id>, children: Vec<Id>) -> Object {
    let author = id(this + 1);
    Object::new(
        id(this),
        0x0006_000d,
        vec![
            (0x1d09, Value::U32(1)),
            LAST_MODIFIED,
            (0x1c20, Value::Objects(children)),
            (0x1c03, Value::U8(1)),
            (0x1c1f, Value::Objects(contents)),
            (0x1d78, Value::Object(author)),
            (0x1d79, Value::Object(author)),
        ],
    )
}

#[must_use]
pub fn author(this: usize) -> Object {
    Object::new(id(this), 0x0012_0001, vec![(0x1d75, text("debar"))])
}

#[must_use]
pub fn outline(this: usize, items: Vec<Id>) -> Object {
    Object::new(
        id(this),
        0x0006_000c,
        vec![
            LAST_MODIFIED,
            (0x1c20, Value::Objects(items)),
            (0x1c03, Value::U8(1)),
            (
                0x1c12,
                Value::Bytes([[1, 0, 0, 0], 36f32.to_le_bytes()].concat()),
            ),
        ],
    )
}

#[must_use]
pub fn page(number: usize, items: Vec<Id>, more: Vec<Object>) -> Space {
    let first = 0x10_000 * (number + 1);
    let [manifest, metadata, page] = [0, 1, 2].map(|more| id(first + more));
    let mut objects = vec![
        Object::new(
            manifest,
            0x0006_0037,
            vec![(0x1c1f, Value::Objects(vec![page]))],
        ),
        Object::new(
            metadata,
            0x0002_0030,
            vec![
                (0x1c30, Value::Bytes(identity(first).to_vec())),
                (0x1cf3, text("a page")),
                (0x1c65, Value::U64(1)),
            ],
        ),
        Object::new(
            page,
            0x0006_000b,
            vec![LAST_MODIFIED, (0x1c20, Value::Objects(items))],
        ),
    ];
    objects.extend(more);
    Space {
        cell: (id(1), id(first + 3)),
        content: Some(manifest),
        metadata: Some(metadata),
        objects,
    }
}

#[must_use]
pub fn section_of(pages: Vec<Space>) -> Package {
    let [root, metadata, series] = [0x100, 0x101, 0x102].map(id);
    let cells = pages.iter().map(|page| page.cell).collect();
    Package {
        header: header_properties(),
        section: Space {
            cell: (id(1), id(6)),
            content: Some(root),
            metadata: Some(metadata),
            objects: vec![
                Object::new(
                    root,
                    0x0006_0007,
                    vec![
                        (0x1c30, Value::Bytes(identity(0x100).to_vec())),
                        (0x1c20, Value::Objects(vec![series])),
                        (0x1c65, Value::U64(1)),
                    ],
                ),
                Object::new(
                    metadata,
                    0x0002_0031,
                    vec![(0x1d82, Value::U32(42)), (0x348b, Value::U32(42))],
                ),
                Object::new(
                    series,
                    0x0006_0008,
                    vec![
                        (0x1c30, Value::Bytes(identity(0x102).to_vec())),
                        (0x1d63, Value::Spaces(cells)),
                    ],
                ),
            ],
        },
        pages,
        elements_beside: Vec::new(),
        more_mappings: Vec::new(),
        after: Vec::new(),
    }
}

#[must_use]
pub fn section_saved_online(files: &[&[u8]]) -> Vec<u8> {
    let first = 0x20_000;
    let mut contents = Vec::new();
    let mut objects = Vec::new();
    for (number, file) in files.iter().enumerate() {
        let at = first + 0x100 + number * 2;
        contents.push(id(at));
        objects.extend(attachment(at, "attached.bin", file));
    }
    objects.push(outline(first + 0x10, vec![id(first + 0x20)]));
    objects.push(outline_element(first + 0x20, contents, Vec::new()));
    objects.push(author(first + 0x21));
    section_of(vec![page(0, vec![id(first + 0x10)], objects)]).bytes()
}
