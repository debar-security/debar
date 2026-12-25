use std::ops::Range;

pub const BLOCK: usize = 4096;
pub const NODE: usize = 4096;
pub const CHUNK: usize = 65536;
pub const HEADER_AT: usize = 1024;
const HEADER_BYTES: usize = 512;
const SPARE_HEADER_FROM_THE_END: usize = 1024;
const FILE_OF_BAD_BLOCKS: u32 = 5;
const EXTENTS_IN_A_RECORD: usize = 8;
const FIRST_FILE_NUMBER: u32 = 16;
const ROOT: u32 = 2;
const REGULAR_FILE: u16 = 0o100_644;
const COMPRESSED: u8 = 0x20;
const LARGEST_NODE_HEADER: usize = 14;
const COMPRESSION_ATTRIBUTE: &str = "com.apple.decmpfs";
const COMPRESSION_IN_A_FORK_AT: usize = 256;
const BITS_IN_A_BLOCK: usize = 8 * BLOCK;
const MAP_OF_NODES_BYTES: usize = NODE - LARGEST_NODE_HEADER - 106 - 128 - 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    InTheRecord(Vec<u8>),
    InAFork(Vec<u8>),
}

#[derive(Debug, Clone)]
pub struct File {
    pub name: String,
    pub mode: u16,
    pub said_to_be_compressed: bool,
    pub data: Vec<u8>,
    pub resource: Vec<u8>,
    pub attributes: Vec<(String, Value)>,
    pub pieces: usize,
    pub blocks_behind_the_end: usize,
    pub link: Link,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Link {
    pub leads_to_another_file: bool,
    pub number: u32,
    pub chained: Option<Chained>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Chained {
    pub first: u32,
    pub before: u32,
    pub after: u32,
}

#[derive(Debug, Clone)]
pub struct Folder {
    pub name: String,
    pub within: Option<usize>,
    pub files: Vec<File>,
}

impl File {
    #[must_use]
    pub fn holding(name: &str, data: &[u8]) -> Self {
        Self {
            name: name.to_owned(),
            mode: REGULAR_FILE,
            said_to_be_compressed: false,
            data: data.to_vec(),
            resource: Vec::new(),
            attributes: Vec::new(),
            pieces: 1,
            blocks_behind_the_end: 0,
            link: Link::default(),
        }
    }

    #[must_use]
    pub const fn linked(mut self, link: Link) -> Self {
        self.link = link;
        self
    }

    #[must_use]
    pub fn with_a_resource_fork(mut self, resource: &[u8]) -> Self {
        self.resource = resource.to_vec();
        self
    }

    #[must_use]
    pub fn with_an_attribute(mut self, name: &str, value: Value) -> Self {
        self.attributes.push((name.to_owned(), value));
        self
    }

    #[must_use]
    pub const fn in_pieces(mut self, pieces: usize) -> Self {
        self.pieces = pieces;
        self
    }

    #[must_use]
    pub const fn of_mode(mut self, mode: u16) -> Self {
        self.mode = mode;
        self
    }

    #[must_use]
    pub fn compressed(name: &str, method: u32, size: usize, packed: Packed) -> Self {
        let mut value = b"fpmc".to_vec();
        value.extend(method.to_le_bytes());
        value.extend(u64::try_from(size).unwrap_or(u64::MAX).to_le_bytes());
        let mut file = Self::holding(name, &[]);
        match packed {
            Packed::InTheAttribute(packed) => value.extend(packed),
            Packed::InTheResourceFork(fork) => file.resource = fork,
        }
        file.said_to_be_compressed = true;
        file.with_an_attribute(COMPRESSION_ATTRIBUTE, Value::InTheRecord(value))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Packed {
    InTheAttribute(Vec<u8>),
    InTheResourceFork(Vec<u8>),
}

#[must_use]
pub fn chunks_between_offsets(chunks: &[Vec<u8>]) -> Vec<u8> {
    let mut fork = Vec::new();
    let mut at = chunks.len().saturating_add(1).saturating_mul(4);
    fork.extend(word_from_the_little_end(at));
    for chunk in chunks {
        at = at.saturating_add(chunk.len());
        fork.extend(word_from_the_little_end(at));
    }
    fork.extend(chunks.concat());
    fork
}

#[must_use]
pub fn chunks_in_a_resource(chunks: &[Vec<u8>]) -> Vec<u8> {
    let mut table = word_from_the_little_end(chunks.len()).to_vec();
    let mut at = chunks.len().saturating_mul(8).saturating_add(4);
    for chunk in chunks {
        table.extend(word_from_the_little_end(at));
        table.extend(word_from_the_little_end(chunk.len()));
        at = at.saturating_add(chunk.len());
    }
    table.extend(chunks.concat());
    let data_bytes = table.len().saturating_add(4);
    let map_at = COMPRESSION_IN_A_FORK_AT.saturating_add(data_bytes);
    let mut fork = Vec::new();
    for word in [COMPRESSION_IN_A_FORK_AT, map_at, data_bytes, 50] {
        fork.extend(word_of(word));
    }
    fork.resize(COMPRESSION_IN_A_FORK_AT, 0);
    fork.extend(word_of(table.len()));
    fork.extend(table);
    fork.extend([0; 24]);
    fork.extend([0, 28, 0, 50, 0, 0]);
    fork.extend(b"cmpf");
    fork.extend([0, 0, 0, 10]);
    fork.extend([0, 1, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0]);
    fork
}

#[derive(Debug, Clone)]
pub struct HfsPlusVolume {
    pub files: Vec<File>,
    pub folders: Vec<Folder>,
    pub boot_blocks: Vec<u8>,
    pub behind_the_volume: Vec<u8>,
    pub blocks_of_nothing: Vec<Vec<u8>>,
    pub bad_blocks: usize,
}

impl HfsPlusVolume {
    #[must_use]
    pub fn of(files: Vec<File>) -> Self {
        Self {
            files,
            folders: Vec::new(),
            boot_blocks: vec![0; HEADER_AT],
            behind_the_volume: Vec::new(),
            blocks_of_nothing: Vec::new(),
            bad_blocks: 0,
        }
    }

    #[must_use]
    pub fn with_a_folder(mut self, folder: Folder) -> Self {
        self.folders.push(folder);
        self
    }

    fn each_file(&self) -> impl Iterator<Item = (u32, u32, &File)> {
        let in_folders = self
            .folders
            .iter()
            .enumerate()
            .flat_map(move |(index, folder)| {
                folder
                    .files
                    .iter()
                    .map(move |file| (self.number_of(index), file))
            });
        self.files
            .iter()
            .map(|file| (ROOT, file))
            .chain(in_folders)
            .zip(FIRST_FILE_NUMBER..)
            .map(|((parent, file), number)| (number, parent, file))
    }

    fn count_of_files(&self) -> usize {
        self.each_file().count()
    }

    fn number_of(&self, folder: usize) -> u32 {
        let files = self.folders.iter().fold(self.files.len(), |files, folder| {
            files.saturating_add(folder.files.len())
        });
        FIRST_FILE_NUMBER.saturating_add(narrow(files.saturating_add(folder)))
    }

    fn records_of_folders(&self) -> Vec<Record> {
        let held_in = |parent: Option<usize>| {
            self.folders
                .iter()
                .filter(|folder| folder.within == parent)
                .count()
        };
        let root = self.files.len().saturating_add(held_in(None));
        let mut records = vec![
            catalog_record(1, "volume", &folder_record(ROOT, root)),
            catalog_record(ROOT, "", &thread(3, 1, "volume")),
        ];
        for (index, folder) in self.folders.iter().enumerate() {
            let number = self.number_of(index);
            let parent = folder.within.map_or(ROOT, |within| self.number_of(within));
            let children = folder.files.len().saturating_add(held_in(Some(index)));
            records.push(catalog_record(
                parent,
                &folder.name,
                &folder_record(number, children),
            ));
            records.push(catalog_record(number, "", &thread(3, parent, &folder.name)));
        }
        records
    }
}

#[derive(Debug, Clone)]
pub struct Written {
    pub bytes: Vec<u8>,
    pub extents: Range<usize>,
    pub catalog: Range<usize>,
    pub attributes: Range<usize>,
    pub allocation: Range<usize>,
}

#[derive(Clone)]
struct Extent {
    first: usize,
    blocks: usize,
}

struct Blocks {
    bytes: Vec<u8>,
    allocated: Vec<bool>,
}

impl Blocks {
    fn placed(&mut self, contents: &[u8], pieces: usize, behind_the_end: usize) -> Vec<Extent> {
        if contents.is_empty() {
            return Vec::new();
        }
        let blocks = contents.len().div_ceil(BLOCK);
        let pieces = pieces.clamp(1, blocks);
        let each = blocks.div_ceil(pieces);
        let mut extents = Vec::new();
        for piece in contents.chunks(each.saturating_mul(BLOCK)) {
            if !extents.is_empty() {
                self.allocated.push(false);
                self.bytes.extend([0; BLOCK]);
            }
            let first = self.allocated.len();
            let blocks = piece.len().div_ceil(BLOCK);
            self.bytes.extend(piece);
            self.allocated.resize(first.saturating_add(blocks), true);
            self.bytes
                .resize(self.allocated.len().saturating_mul(BLOCK), 0);
            extents.push(Extent { first, blocks });
        }
        if let Some(last) = extents.last_mut() {
            last.blocks = last.blocks.saturating_add(behind_the_end);
            self.allocated
                .resize(self.allocated.len().saturating_add(behind_the_end), true);
            self.bytes
                .resize(self.allocated.len().saturating_mul(BLOCK), 0);
        }
        extents
    }
}

struct Record {
    key: Vec<u8>,
    order: (u32, Vec<u16>, u32),
    body: Vec<u8>,
}

impl Record {
    fn written(&self) -> Vec<u8> {
        let mut bytes = half_of(self.key.len()).to_vec();
        bytes.extend(&self.key);
        bytes.extend(&self.body);
        if !bytes.len().is_multiple_of(2) {
            bytes.push(0);
        }
        bytes
    }
}

fn bitmap_of(allocated: &[bool], blocks: usize) -> Vec<u8> {
    let mut bitmap = vec![0u8; blocks.saturating_mul(BLOCK)];
    for (block, _) in allocated.iter().enumerate().filter(|(_, is_so)| **is_so) {
        marked(&mut bitmap, block);
    }
    bitmap
}

#[must_use]
pub fn hfs_plus_volume(volume: &HfsPlusVolume) -> Written {
    let mut blocks = Blocks {
        bytes: vec![0; BLOCK],
        allocated: vec![true],
    };
    let mut further = Vec::new();
    let mut catalog = volume.records_of_folders();
    let mut attributes = Vec::new();
    for bytes in &volume.blocks_of_nothing {
        blocks.placed(bytes, 1, 0);
    }
    further.extend(records_of_bad_blocks(volume.bad_blocks, &mut blocks));
    for (number, parent, file) in volume.each_file() {
        let data = blocks.placed(&file.data, file.pieces, file.blocks_behind_the_end);
        let resource = blocks.placed(&file.resource, file.pieces, 0);
        further.extend(further_extents(number, 0, &data));
        further.extend(further_extents(number, 0xff, &resource));
        catalog.push(catalog_record(
            parent,
            &file.name,
            &file_record(number, file, &data, &resource),
        ));
        catalog.push(catalog_record(number, "", &thread(4, parent, &file.name)));
        for (name, value) in &file.attributes {
            attributes.extend(attribute_records(
                number,
                name,
                value,
                file.pieces,
                &mut blocks,
            ));
        }
    }
    let extents_file = tree(further, 10);
    let catalog_file = tree(catalog, 516);
    let attributes_file = if attributes.is_empty() {
        Vec::new()
    } else {
        tree(attributes, 266)
    };
    let extents_placed = blocks.placed(&extents_file, 1, 0);
    let catalog_placed = blocks.placed(&catalog_file, 1, 0);
    let attributes_placed = blocks.placed(&attributes_file, 1, 0);
    let before_the_bitmap = blocks.allocated.len();
    let bitmap_blocks = before_the_bitmap
        .saturating_add(8)
        .div_ceil(BITS_IN_A_BLOCK);
    let all = before_the_bitmap
        .saturating_add(bitmap_blocks)
        .saturating_add(1);
    blocks.allocated.resize(all, true);
    let bitmap = bitmap_of(&blocks.allocated, bitmap_blocks);
    blocks.bytes.extend(&bitmap);
    let allocation_placed = vec![Extent {
        first: before_the_bitmap,
        blocks: bitmap_blocks,
    }];
    blocks.bytes.resize(all.saturating_mul(BLOCK), 0);
    let mut header = Vec::from(*b"H+\0\x04");
    header.resize(32, 0);
    header.extend(word_of(volume.count_of_files()));
    header.extend(word_of(volume.folders.len()));
    header.extend(word_of(BLOCK));
    header.extend(word_of(all));
    let free = blocks.allocated.iter().filter(|is_so| !**is_so).count();
    header.extend(word_of(free));
    header.resize(56, 0);
    header.extend(word_of(BLOCK));
    header.extend(word_of(BLOCK));
    header.extend(volume.number_of(volume.folders.len()).to_be_bytes());
    header.resize(72, 0);
    header.extend(1u64.to_be_bytes());
    header.resize(112, 0);
    header.extend(fork_of(bitmap.len(), &allocation_placed));
    header.extend(fork_of(extents_file.len(), &extents_placed));
    header.extend(fork_of(catalog_file.len(), &catalog_placed));
    header.extend(fork_of(attributes_file.len(), &attributes_placed));
    header.resize(HEADER_BYTES, 0);
    let mut bytes = blocks.bytes;
    let spare_at = bytes.len().saturating_sub(SPARE_HEADER_FROM_THE_END);
    for (at, written) in [
        (0, &volume.boot_blocks),
        (HEADER_AT, &header),
        (spare_at, &header),
    ] {
        for (byte, new) in bytes.iter_mut().skip(at).zip(written) {
            *byte = *new;
        }
    }
    bytes.extend(&volume.behind_the_volume);
    Written {
        extents: place(&extents_placed, extents_file.len()),
        catalog: place(&catalog_placed, catalog_file.len()),
        attributes: place(&attributes_placed, attributes_file.len()),
        allocation: place(&allocation_placed, bitmap.len()),
        bytes,
    }
}

fn place(extents: &[Extent], length: usize) -> std::ops::Range<usize> {
    let start = extents
        .first()
        .map_or(0, |extent| extent.first.saturating_mul(BLOCK));
    start..start.saturating_add(length)
}

fn blocks_of(extents: &[Extent]) -> usize {
    extents
        .iter()
        .fold(0, |blocks, extent| blocks.saturating_add(extent.blocks))
}

fn marked(bitmap: &mut [u8], bit: usize) {
    if let Some(byte) = bitmap.get_mut(bit / 8) {
        *byte |= 0x80u8.checked_shr(narrow(bit % 8)).unwrap_or(0);
    }
}

fn narrow(number: usize) -> u32 {
    u32::try_from(number).unwrap_or(u32::MAX)
}

fn units(name: &str) -> Vec<u16> {
    name.encode_utf16().collect()
}

fn counted_name(name: &str) -> Vec<u8> {
    let units = units(name);
    let mut bytes = half_of(units.len()).to_vec();
    bytes.extend(units.iter().flat_map(|unit| unit.to_be_bytes()));
    bytes
}

fn catalog_record(parent: u32, name: &str, body: &[u8]) -> Record {
    let mut key = parent.to_be_bytes().to_vec();
    key.extend(counted_name(name));
    Record {
        key,
        order: (
            parent,
            units(&name.to_lowercase())
                .into_iter()
                .map(|unit| if unit == 0 { u16::MAX } else { unit })
                .collect(),
            0,
        ),
        body: body.to_vec(),
    }
}

fn folder_record(number: u32, children: usize) -> Vec<u8> {
    let mut body = vec![0, 1, 0, 0];
    body.extend(word_of(children));
    body.extend(number.to_be_bytes());
    body.resize(42, 0);
    body.extend(0o040_755u16.to_be_bytes());
    body.resize(88, 0);
    body
}

fn thread(kind: u16, parent: u32, name: &str) -> Vec<u8> {
    let mut body = kind.to_be_bytes().to_vec();
    body.extend([0, 0]);
    body.extend(parent.to_be_bytes());
    body.extend(counted_name(name));
    body
}

fn file_record(number: u32, file: &File, data: &[Extent], resource: &[Extent]) -> Vec<u8> {
    let has_attributes = if file.attributes.is_empty() { 0 } else { 4 };
    let chained = file.link.chained;
    let is_chained = if chained.is_some() { 0x20 } else { 0 };
    let first = chained.map_or(0, |chained| chained.first);
    let mut body = vec![0, 2, 0, 2 | has_attributes | is_chained];
    body.extend(first.to_be_bytes());
    body.extend(number.to_be_bytes());
    body.resize(32, 0);
    for beside in chained.map_or([0; 2], |chained| [chained.before, chained.after]) {
        body.extend(beside.to_be_bytes());
    }
    body.resize(41, 0);
    body.push(if file.said_to_be_compressed {
        COMPRESSED
    } else {
        0
    });
    body.extend(file.mode.to_be_bytes());
    body.extend(file.link.number.to_be_bytes());
    if file.link.leads_to_another_file {
        body.extend(b"hlnkhfs+");
    }
    body.resize(88, 0);
    body.extend(fork_of(file.data.len(), data));
    body.extend(fork_of(file.resource.len(), resource));
    body
}

fn attribute_records(
    number: u32,
    name: &str,
    value: &Value,
    pieces: usize,
    blocks: &mut Blocks,
) -> Vec<Record> {
    let record = |first_block: usize, body: Vec<u8>| {
        let mut key = vec![0, 0];
        key.extend(number.to_be_bytes());
        key.extend(word_of(first_block));
        key.extend(counted_name(name));
        Record {
            key,
            order: (number, units(name), narrow(first_block)),
            body,
        }
    };
    match value {
        Value::InTheRecord(value) => {
            let mut body = vec![0, 0, 0, 0x10, 0, 0, 0, 0, 0, 0, 0, 0];
            body.extend(word_of(value.len()));
            body.extend(value);
            vec![record(0, body)]
        }
        Value::InAFork(value) => {
            let extents = blocks.placed(value, pieces, 0);
            let mut body = vec![0, 0, 0, 0x20, 0, 0, 0, 0];
            body.extend(fork_of(value.len(), &extents));
            let mut records = vec![record(0, body)];
            let mut passed = 0;
            for (index, group) in extents.chunks(EXTENTS_IN_A_RECORD).enumerate() {
                if index > 0 {
                    let mut body = vec![0, 0, 0, 0x30, 0, 0, 0, 0];
                    body.extend(extent_record(group));
                    records.push(record(passed, body));
                }
                passed = passed.saturating_add(blocks_of(group));
            }
            records
        }
    }
}

fn records_of_bad_blocks(bad: usize, blocks: &mut Blocks) -> Vec<Record> {
    let mut extents = vec![
        Extent {
            first: 0,
            blocks: 0
        };
        EXTENTS_IN_A_RECORD
    ];
    for _ in 0..bad {
        blocks.placed(b"", 1, 1);
        extents.extend(blocks.placed(&[0; BLOCK], 1, 0));
    }
    further_extents(FILE_OF_BAD_BLOCKS, 0, &extents)
}

fn further_extents(number: u32, kind: u8, extents: &[Extent]) -> Vec<Record> {
    let mut records = Vec::new();
    let mut passed = 0;
    for (index, group) in extents.chunks(EXTENTS_IN_A_RECORD).enumerate() {
        if index > 0 {
            let mut key = vec![kind, 0];
            key.extend(number.to_be_bytes());
            key.extend(word_of(passed));
            records.push(Record {
                key,
                order: (number, vec![u16::from(kind)], narrow(passed)),
                body: extent_record(group),
            });
        }
        passed = passed.saturating_add(blocks_of(group));
    }
    records
}

fn fork_of(length: usize, extents: &[Extent]) -> Vec<u8> {
    let mut bytes = u64::try_from(length)
        .unwrap_or(u64::MAX)
        .to_be_bytes()
        .to_vec();
    bytes.extend(word_of(if extents.is_empty() { 0 } else { BLOCK }));
    bytes.extend(word_of(blocks_of(extents)));
    bytes.extend(extent_record(
        extents
            .chunks(EXTENTS_IN_A_RECORD)
            .next()
            .unwrap_or_default(),
    ));
    bytes
}

fn extent_record(extents: &[Extent]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for extent in extents {
        bytes.extend(word_of(extent.first));
        bytes.extend(word_of(extent.blocks));
    }
    bytes.resize(EXTENTS_IN_A_RECORD.saturating_mul(8), 0);
    bytes
}

fn tree(mut records: Vec<Record>, longest_key: u16) -> Vec<u8> {
    records.sort_by(|one, other| one.order.cmp(&other.order));
    let count = records.len();
    let mut nodes: Vec<Vec<u8>> = vec![Vec::new()];
    let mut level: Vec<(Vec<u8>, usize)> = Vec::new();
    let mut keys: Vec<Vec<u8>> = records.iter().map(|record| record.key.clone()).collect();
    let mut entries: Vec<Vec<u8>> = records.iter().map(Record::written).collect();
    let first_leaf = usize::from(count > 0);
    let mut last_leaf = 0;
    let mut depth = 0u8;
    while !entries.is_empty() && (depth == 0 || level.len() > 1) {
        depth = depth.saturating_add(1);
        let kind = if depth == 1 { 0xff } else { 0 };
        let first = nodes.len();
        let groups = grouped(entries);
        level.clear();
        let mut keys_left = keys.into_iter();
        for (number, group) in (first..).zip(&groups) {
            let before = if number == first {
                0
            } else {
                number.saturating_sub(1)
            };
            let is_the_last = nodes.len().saturating_add(1) == first.saturating_add(groups.len());
            let after = if is_the_last {
                0
            } else {
                number.saturating_add(1)
            };
            nodes.push(node(after, before, kind, depth, group));
            level.extend(keys_left.next().map(|key| (key, number)));
            for _ in group.iter().skip(1) {
                keys_left.next();
            }
        }
        if depth == 1 {
            last_leaf = nodes.len().saturating_sub(1);
        }
        entries = level
            .iter()
            .map(|(key, number)| {
                let mut bytes = half_of(key.len()).to_vec();
                bytes.extend(key);
                if !bytes.len().is_multiple_of(2) {
                    bytes.push(0);
                }
                bytes.extend(word_of(*number));
                bytes
            })
            .collect();
        keys = level.iter().map(|(key, _)| key.clone()).collect();
    }
    let root = level.first().map_or(0, |(_, number)| *number);
    let mut header = u16::from(depth).to_be_bytes().to_vec();
    for word in [root, count, first_leaf, last_leaf] {
        header.extend(word_of(word));
    }
    header.extend(half_of(NODE));
    header.extend(longest_key.to_be_bytes());
    header.extend(word_of(nodes.len()));
    header.extend(word_of(0));
    header.resize(38, 0);
    let has_long_keys_of_any_length = 6;
    header.extend(word_of(has_long_keys_of_any_length));
    header.resize(106, 0);
    let mut map = vec![0u8; MAP_OF_NODES_BYTES];
    for number in 0..nodes.len() {
        marked(&mut map, number);
    }
    if let Some(first) = nodes.first_mut() {
        *first = node(0, 0, 1, 0, &[header, vec![0; 128], map]);
    }
    nodes.concat()
}

fn grouped(records: Vec<Vec<u8>>) -> Vec<Vec<Vec<u8>>> {
    let mut groups: Vec<Vec<Vec<u8>>> = Vec::new();
    let mut room = 0;
    for record in records {
        let needed = record.len().saturating_add(2);
        if groups.is_empty() || needed > room {
            groups.push(Vec::new());
            room = NODE.saturating_sub(LARGEST_NODE_HEADER.saturating_add(4));
        }
        room = room.saturating_sub(needed);
        if let Some(group) = groups.last_mut() {
            group.push(record);
        }
    }
    groups
}

fn node(after: usize, before: usize, kind: u8, height: u8, records: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = word_of(after).to_vec();
    bytes.extend(word_of(before));
    bytes.extend([kind, height]);
    bytes.extend(half_of(records.len()));
    bytes.extend([0, 0]);
    let mut offsets = Vec::new();
    for record in records {
        offsets.push(half_of(bytes.len()));
        bytes.extend(record);
    }
    offsets.push(half_of(bytes.len()));
    offsets.reverse();
    let offsets = offsets.concat();
    assert!(
        bytes.len().saturating_add(offsets.len()) <= NODE,
        "a record fits a node"
    );
    bytes.resize(NODE.saturating_sub(offsets.len()), 0);
    bytes.extend(offsets);
    bytes
}

fn word_of(number: usize) -> [u8; 4] {
    narrow(number).to_be_bytes()
}

fn word_from_the_little_end(number: usize) -> [u8; 4] {
    narrow(number).to_le_bytes()
}

fn half_of(number: usize) -> [u8; 2] {
    u16::try_from(number).unwrap_or(u16::MAX).to_be_bytes()
}
