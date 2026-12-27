pub const DELETED: u8 = 4;
pub const HIDDEN: u8 = 1;
pub const DIRECTORY: u8 = 2;
const PARENT: u8 = 8;
const MARK_AT: usize = 32_768;
const RECOGNITION_BYTES: usize = 2048;
const ANCHOR_SECTOR: usize = 256;
const MAIN_SEQUENCE_SECTOR: usize = 128;
const INTEGRITY_SECTOR: usize = 160;
const PARTITION_SECTOR: usize = 257;
pub const FIRST_FILE_SECTOR: usize = PARTITION_SECTOR + FIRST_DATA_BLOCK;
const FIRST_DATA_BLOCK: usize = 136;
const PACKET_BLOCKS: usize = 32;
const PACKETS: usize = 4;
const METADATA_ENTRY_BLOCK: usize = 0;
const METADATA_BLOCK: usize = 40;
const FILE_SET: u16 = 256;
const IDENTIFIER: u16 = 257;
const ALLOCATION_EXTENT: u16 = 258;
const TERMINATOR: u16 = 8;
const FILE_ENTRY: u16 = 261;
const EXTENDED_FILE_ENTRY: u16 = 266;
const A_DIRECTORY: u8 = 4;
const A_FILE: u8 = 5;
const A_STREAM_DIRECTORY: u8 = 13;
const A_VIRTUAL_TABLE: u8 = 248;
const A_METADATA_FILE: u8 = 250;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    Short,
    Long,
    Extended,
    Embedded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Extent {
    Recorded(usize),
    Hole(usize),
    GoesOnInAnotherBlock,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartitionKind {
    Physical,
    Spared,
    Virtual,
    VirtualByTheFirstRevision,
    Metadata,
}

#[derive(Debug, Clone)]
pub struct UdfFile {
    pub name: String,
    pub contents: Vec<u8>,
    pub form: Form,
    pub extents: Vec<Extent>,
    pub characteristics: u8,
    pub streams: Vec<Self>,
}

#[derive(Debug, Clone)]
pub enum UdfNode {
    File(UdfFile),
    Directory { name: String, nodes: Vec<Self> },
}

#[derive(Debug, Clone, Copy)]
pub struct Volume {
    pub sector_bytes: usize,
    pub partition: PartitionKind,
    pub extended_entries: bool,
    pub embedded_directories: bool,
    pub reserve_sequence: bool,
}

impl Default for Volume {
    fn default() -> Self {
        Self {
            sector_bytes: 2048,
            partition: PartitionKind::Physical,
            extended_entries: false,
            embedded_directories: false,
            reserve_sequence: true,
        }
    }
}

impl UdfFile {
    pub fn new(name: &str, contents: &[u8]) -> Self {
        Self {
            name: name.to_owned(),
            contents: contents.to_vec(),
            form: Form::Short,
            extents: vec![Extent::Recorded(contents.len())],
            characteristics: 0,
            streams: Vec::new(),
        }
    }
}

impl UdfNode {
    pub fn file(name: &str, contents: &[u8]) -> Self {
        Self::File(UdfFile::new(name, contents))
    }

    pub fn directory(name: &str, nodes: Vec<Self>) -> Self {
        Self::Directory {
            name: name.to_owned(),
            nodes,
        }
    }
}

fn low_32(value: usize) -> [u8; 4] {
    u32::try_from(value).unwrap().to_le_bytes()
}

fn low_16(value: usize) -> [u8; 2] {
    u16::try_from(value).unwrap().to_le_bytes()
}

fn check_of(bytes: &[u8]) -> u16 {
    bytes.iter().fold(0, |check, byte| {
        (0..8).fold(check ^ (u16::from(*byte) << 8), |check, _| {
            if check & 0x8000 == 0 {
                check << 1
            } else {
                (check << 1) ^ 0x1021
            }
        })
    })
}

pub fn tagged(identifier: u16, body: &[u8], location: usize) -> Vec<u8> {
    let mut tag = [identifier.to_le_bytes(), 2u16.to_le_bytes()].concat();
    tag.extend([0, 0]);
    tag.extend(1u16.to_le_bytes());
    tag.extend(check_of(body).to_le_bytes());
    tag.extend(low_16(body.len()));
    tag.extend(low_32(location));
    tag[4] = tag.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte));
    tag.extend(body);
    tag
}

pub fn sealed_again(descriptor: &mut [u8]) {
    let field = |at: usize| u16::from_le_bytes([descriptor[at], descriptor[at + 1]]);
    let location = u32::from_le_bytes(descriptor[12..16].try_into().unwrap());
    let end = 16 + usize::from(field(10));
    let mut again = tagged(
        field(0),
        &descriptor[16..end],
        usize::try_from(location).unwrap(),
    );
    again[2..4].copy_from_slice(&descriptor[2..4]);
    again[4] = 0;
    again[4] = again[..16]
        .iter()
        .fold(0, |sum, byte| sum.wrapping_add(*byte));
    descriptor[..end].copy_from_slice(&again);
}

fn long(length: usize, block: usize, partition: u16) -> Vec<u8> {
    let mut stored = [low_32(length), low_32(block)].concat();
    stored.extend(partition.to_le_bytes());
    stored.extend([0; 6]);
    stored
}

fn extent(length: usize, sector: usize) -> Vec<u8> {
    [low_32(length), low_32(sector)].concat()
}

fn entity(name: &str) -> Vec<u8> {
    let mut stored = vec![0];
    stored.extend(name.as_bytes());
    stored.resize(32, 0);
    stored[24..26].copy_from_slice(&[2, 1]);
    stored
}

fn text_field(text: &str, length: usize) -> Vec<u8> {
    let mut stored = vec![8];
    stored.extend(text.as_bytes());
    stored.resize(length, 0);
    stored[length - 1] = u8::try_from(text.len() + 1).unwrap();
    stored
}

fn characters() -> Vec<u8> {
    let mut stored = vec![0];
    stored.extend(b"OSTA Compressed Unicode");
    stored.resize(64, 0);
    stored
}

const STAMP: [u8; 12] = [0, 0x10, 0xea, 7, 12, 23, 10, 0, 0, 0, 0, 0];

struct Disc {
    volume: Volume,
    bytes: Vec<u8>,
    metadata_taken: usize,
    data_taken: usize,
}

struct Entry {
    kind: u8,
    size: usize,
    form: Form,
    descriptors: Vec<u8>,
    streams: Option<usize>,
}

impl Disc {
    fn block_bytes(&self) -> usize {
        self.volume.sector_bytes
    }

    fn put_sector(&mut self, sector: usize, bytes: &[u8]) {
        let at = sector * self.volume.sector_bytes;
        let end = (at + bytes.len()).next_multiple_of(self.volume.sector_bytes);
        if self.bytes.len() < end {
            self.bytes.resize(end, 0);
        }
        self.bytes[at..at + bytes.len()].copy_from_slice(bytes);
    }

    fn metadata_partition(&self) -> u16 {
        match self.volume.partition {
            PartitionKind::Physical | PartitionKind::Spared => 0,
            PartitionKind::Virtual
            | PartitionKind::VirtualByTheFirstRevision
            | PartitionKind::Metadata => 1,
        }
    }

    fn sector_of_metadata(&self, block: usize) -> usize {
        match self.volume.partition {
            PartitionKind::Spared if block / PACKET_BLOCKS == 0 => {
                PARTITION_SECTOR + (PACKETS - 1) * PACKET_BLOCKS + block
            }
            PartitionKind::Physical | PartitionKind::Spared => PARTITION_SECTOR + block,
            PartitionKind::Virtual | PartitionKind::VirtualByTheFirstRevision => {
                PARTITION_SECTOR + virtual_block_lies_at(block)
            }
            PartitionKind::Metadata => PARTITION_SECTOR + METADATA_BLOCK + block,
        }
    }

    fn metadata_blocks(&mut self, bytes: usize) -> usize {
        let block = self.metadata_taken;
        self.metadata_taken += bytes.div_ceil(self.block_bytes()).max(1);
        assert!(self.metadata_taken <= 60, "no room for so many descriptors");
        block
    }

    fn put_metadata(&mut self, block: usize, bytes: &[u8]) {
        for (nth, piece) in bytes.chunks(self.block_bytes()).enumerate() {
            self.put_sector(self.sector_of_metadata(block + nth), piece);
        }
    }

    fn data_blocks(&mut self, bytes: &[u8]) -> usize {
        let block = self.data_taken;
        self.data_taken += bytes.len().div_ceil(self.block_bytes()).max(1);
        self.put_sector(PARTITION_SECTOR + block, bytes);
        block
    }

    fn entry(&self, block: usize, entry: &Entry) -> Vec<u8> {
        let form = match entry.form {
            Form::Short => 0u16,
            Form::Long => 1,
            Form::Extended => 2,
            Form::Embedded => 3,
        };
        let is_extended = self.volume.extended_entries || entry.streams.is_some();
        let mut body = vec![0, 0, 0, 0, 4, 0, 0, 0, 1, 0, 0, entry.kind];
        body.extend([0; 6]);
        body.extend(form.to_le_bytes());
        body.extend([0; 12]);
        body.extend([1, 0, 0, 0, 0, 0, 0, 0]);
        let size = u64::try_from(entry.size).unwrap().to_le_bytes();
        body.extend(size);
        if is_extended {
            body.extend(size);
        }
        body.extend([0; 8]);
        for _ in 0..if is_extended { 4 } else { 3 } {
            body.extend(STAMP);
        }
        body.extend([1, 0, 0, 0]);
        if is_extended {
            body.extend([0; 4]);
        }
        body.extend([0; 16]);
        if is_extended {
            body.extend(entry.streams.map_or_else(
                || vec![0; 16],
                |streams| long(self.block_bytes(), streams, self.metadata_partition()),
            ));
        }
        body.extend(entity("*debar"));
        body.extend([0; 8]);
        body.extend(low_32(0));
        body.extend(low_32(entry.descriptors.len()));
        body.extend(&entry.descriptors);
        let identifier = if is_extended {
            EXTENDED_FILE_ENTRY
        } else {
            FILE_ENTRY
        };
        let stored = tagged(identifier, &body, block);
        assert!(stored.len() <= self.block_bytes());
        stored
    }

    fn identifier(&self, name: &str, entry: usize, characteristics: u8, block: usize) -> Vec<u8> {
        let mut stored_name = Vec::new();
        if !name.is_empty() {
            stored_name.push(8);
            stored_name.extend(name.as_bytes());
        }
        let mut body = vec![
            1,
            0,
            characteristics,
            u8::try_from(stored_name.len()).unwrap(),
        ];
        body.extend(long(self.block_bytes(), entry, self.metadata_partition()));
        body.extend([0; 2]);
        body.extend(stored_name);
        body.resize((16 + body.len()).next_multiple_of(4) - 16, 0);
        tagged(IDENTIFIER, &body, block)
    }

    fn descriptor(form: Form, length: usize, block: usize, partition: u16) -> Vec<u8> {
        match form {
            Form::Short => extent(length, block),
            Form::Long => long(length, block, partition),
            Form::Extended => [
                low_32(length).to_vec(),
                low_32(length & 0x3fff_ffff).to_vec(),
                long(length & 0x3fff_ffff, block, partition)[..10].to_vec(),
                vec![0; 2],
            ]
            .concat(),
            Form::Embedded => Vec::new(),
        }
    }

    fn put_file(&mut self, block: usize, file: &UdfFile) {
        let streams = (!file.streams.is_empty()).then(|| {
            let nodes: Vec<_> = file.streams.iter().cloned().map(UdfNode::File).collect();
            let streams = self.metadata_blocks(1);
            self.put_directory(streams, streams, &nodes, A_STREAM_DIRECTORY);
            streams
        });
        let form = if file.form == Form::Short && self.metadata_partition() != 0 {
            Form::Long
        } else {
            file.form
        };
        let mut lists = vec![Vec::new()];
        let mut blocks_of_lists = Vec::new();
        let mut at = 0;
        for piece in &file.extents {
            let last = lists.last_mut().unwrap();
            match *piece {
                Extent::Recorded(_) if form == Form::Embedded => last.extend(&file.contents),
                Extent::Recorded(length) => {
                    let data = self.data_blocks(&file.contents[at..at + length]);
                    last.extend(Self::descriptor(form, length, data, 0));
                    at += length;
                }
                Extent::Hole(length) => {
                    last.extend(Self::descriptor(form, length | 0x8000_0000, 0, 0));
                    at += length;
                }
                Extent::GoesOnInAnotherBlock => {
                    let next = self.metadata_blocks(1);
                    let partition = self.metadata_partition();
                    let length = self.block_bytes() | 0xc000_0000;
                    last.extend(Self::descriptor(form, length, next, partition));
                    blocks_of_lists.push(next);
                    lists.push(Vec::new());
                }
            }
        }
        for (next, list) in blocks_of_lists.iter().zip(&lists[1..]) {
            let body = [&[0; 4][..], &low_32(list.len()), list].concat();
            self.put_metadata(*next, &tagged(ALLOCATION_EXTENT, &body, *next));
        }
        let entry = Entry {
            kind: A_FILE,
            size: file.contents.len(),
            form,
            descriptors: lists.swap_remove(0),
            streams,
        };
        self.put_metadata(block, &self.entry(block, &entry));
    }

    fn put_directory(&mut self, block: usize, parent: usize, nodes: &[UdfNode], kind: u8) {
        let named = |node: &UdfNode| match node {
            UdfNode::File(file) => (file.name.clone(), file.characteristics),
            UdfNode::Directory { name, .. } => (name.clone(), DIRECTORY),
        };
        let first = self.identifier("", parent, PARENT | DIRECTORY, 0).len();
        let length = nodes.iter().fold(first, |length, node| {
            length + self.identifier(&named(node).0, 0, 0, 0).len()
        });
        let embedded = self.volume.embedded_directories || kind == A_STREAM_DIRECTORY;
        let listing_block = if embedded {
            block
        } else {
            self.metadata_blocks(length)
        };
        let mut listing = self.identifier("", parent, PARENT | DIRECTORY, listing_block);
        let blocks: Vec<_> = nodes.iter().map(|_| self.metadata_blocks(1)).collect();
        for (node, entry) in nodes.iter().zip(&blocks) {
            let (name, characteristics) = named(node);
            let lies_in = listing_block
                + if embedded {
                    0
                } else {
                    listing.len() / self.block_bytes()
                };
            listing.extend(self.identifier(&name, *entry, characteristics, lies_in));
        }
        for (node, entry) in nodes.iter().zip(&blocks) {
            match node {
                UdfNode::File(file) => self.put_file(*entry, file),
                UdfNode::Directory { nodes, .. } => {
                    self.put_directory(*entry, block, nodes, A_DIRECTORY);
                }
            }
        }
        let (form, descriptors) = if embedded {
            (Form::Embedded, listing.clone())
        } else {
            self.put_metadata(listing_block, &listing);
            (Form::Short, extent(listing.len(), listing_block))
        };
        let entry = Entry {
            kind,
            size: listing.len(),
            form,
            descriptors,
            streams: None,
        };
        self.put_metadata(block, &self.entry(block, &entry));
    }

    fn partition_maps(&self) -> (usize, Vec<u8>) {
        let physical = vec![1, 6, 1, 0, 0, 0];
        let revision = match self.volume.partition {
            PartitionKind::VirtualByTheFirstRevision => [0x50, 1],
            PartitionKind::Physical
            | PartitionKind::Spared
            | PartitionKind::Virtual
            | PartitionKind::Metadata => [0x01, 2],
        };
        let second = |name: &str, rest: &[u8]| {
            let mut map = vec![2, 64, 0, 0];
            map.extend(entity(name));
            map[28..30].copy_from_slice(&revision);
            map.extend([1, 0, 0, 0]);
            map.extend(rest);
            map.resize(64, 0);
            map
        };
        let table = low_32(PARTITION_SECTOR + PACKETS * PACKET_BLOCKS);
        match self.volume.partition {
            PartitionKind::Physical => (1, physical),
            PartitionKind::Spared => {
                let mut rest = low_16(PACKET_BLOCKS).to_vec();
                rest.extend([1, 0]);
                rest.extend(low_32(self.block_bytes()));
                rest.extend(table);
                (1, second("*UDF Sparable Partition", &rest))
            }
            PartitionKind::Virtual | PartitionKind::VirtualByTheFirstRevision => (
                2,
                [physical, second("*UDF Virtual Partition", &[])].concat(),
            ),
            PartitionKind::Metadata => {
                let rest = [
                    low_32(METADATA_ENTRY_BLOCK),
                    low_32(METADATA_ENTRY_BLOCK + 1),
                    [0xff; 4],
                ]
                .concat();
                (
                    2,
                    [physical, second("*UDF Metadata Partition", &rest)].concat(),
                )
            }
        }
    }

    fn sequence(&self, at: usize, partition_blocks: usize) -> Vec<Vec<u8>> {
        let block = self.block_bytes();
        let implementation = entity("*debar");
        let mut primary = [low_32(1), low_32(0)].concat();
        primary.extend(text_field("VOLUME", 32));
        primary.extend([1, 0, 1, 0, 2, 0, 2, 0, 1, 0, 0, 0, 1, 0, 0, 0]);
        primary.extend(text_field("SET", 128));
        primary.extend([characters(), characters(), vec![0; 16]].concat());
        primary.extend([entity("*debar"), STAMP.to_vec(), implementation.clone()].concat());
        primary.resize(496, 0);
        let mut use_of_the_writer = low_32(2).to_vec();
        use_of_the_writer.extend(entity("*UDF LV Info"));
        use_of_the_writer.resize(496, 0);
        let (count, maps) = self.partition_maps();
        let mut logical = low_32(3).to_vec();
        logical.extend([characters(), text_field("VOLUME", 128)].concat());
        logical.extend(low_32(block));
        logical.extend(entity("*OSTA UDF Compliant"));
        logical.extend(long(2 * block, 0, self.metadata_partition()));
        logical.extend([low_32(maps.len()), low_32(count)].concat());
        logical.extend([implementation.clone(), vec![0; 128]].concat());
        logical.extend(extent(2 * block, INTEGRITY_SECTOR));
        logical.extend(maps);
        let mut partition = low_32(4).to_vec();
        partition.extend([1, 0, 0, 0]);
        partition.extend([entity("+NSR02"), vec![0; 128]].concat());
        partition.extend(
            [
                low_32(1),
                low_32(PARTITION_SECTOR),
                low_32(partition_blocks),
            ]
            .concat(),
        );
        partition.extend(implementation);
        partition.resize(496, 0);
        let mut unallocated = [low_32(5), low_32(0)].concat();
        unallocated.resize(496, 0);
        [
            (1, primary),
            (4, use_of_the_writer),
            (6, logical),
            (5, partition),
            (7, unallocated),
            (TERMINATOR, vec![0; 496]),
        ]
        .iter()
        .enumerate()
        .map(|(nth, (identifier, body))| tagged(*identifier, body, at + nth))
        .collect()
    }

    fn put_the_table_of_the_partition(&mut self) {
        let block = self.block_bytes();
        match self.volume.partition {
            PartitionKind::Physical => {}
            PartitionKind::Spared => {
                let mut body = entity("*UDF Sparing Table");
                body.extend([1, 0, 0, 0, 1, 0, 0, 0]);
                body.extend(low_32(0));
                body.extend(low_32(PARTITION_SECTOR + (PACKETS - 1) * PACKET_BLOCKS));
                let sector = PARTITION_SECTOR + PACKETS * PACKET_BLOCKS;
                self.put_sector(sector, &tagged(0, &body, sector));
            }
            PartitionKind::Virtual | PartitionKind::VirtualByTheFirstRevision => {
                let entries: Vec<u8> = (0..self.metadata_taken)
                    .flat_map(|at| low_32(virtual_block_lies_at(at)))
                    .collect();
                let is_first = self.volume.partition == PartitionKind::VirtualByTheFirstRevision;
                let table = if is_first {
                    [entries, entity("*UDF Virtual Alloc Tbl"), vec![0xff; 4]].concat()
                } else {
                    let mut header = vec![152, 0, 0, 0];
                    header.extend(text_field("VOLUME", 128));
                    header.extend([0xff; 4]);
                    header.resize(152, 0);
                    [header, entries].concat()
                };
                let data = self.data_blocks(&table);
                let at = self.data_taken;
                let entry = Entry {
                    kind: if is_first { 0 } else { A_VIRTUAL_TABLE },
                    size: table.len(),
                    form: Form::Short,
                    descriptors: extent(table.len(), data),
                    streams: None,
                };
                self.put_sector(PARTITION_SECTOR + at, &self.entry(at, &entry));
            }
            PartitionKind::Metadata => {
                let length = self.metadata_taken * block;
                let first = length / 2 / block * block;
                for (nth, kind) in [A_METADATA_FILE, A_METADATA_FILE + 1].iter().enumerate() {
                    let at = METADATA_ENTRY_BLOCK + nth;
                    let entry = Entry {
                        kind: *kind,
                        size: length,
                        form: Form::Short,
                        descriptors: [
                            extent(first, METADATA_BLOCK),
                            extent(length - first, METADATA_BLOCK + first / block),
                        ]
                        .concat(),
                        streams: None,
                    };
                    self.put_sector(PARTITION_SECTOR + at, &self.entry(at, &entry));
                }
            }
        }
    }
}

const fn virtual_block_lies_at(block: usize) -> usize {
    59 - block
}

pub fn udf_volume_put_on(
    image: &[u8],
    volume: Volume,
    first_mark_at: usize,
    nodes: &[UdfNode],
) -> Vec<u8> {
    let mut disc = Disc {
        volume,
        bytes: image.to_vec(),
        metadata_taken: 0,
        data_taken: FIRST_DATA_BLOCK,
    };
    for (nth, name) in [b"BEA01", b"NSR02", b"TEA01"].iter().enumerate() {
        let at = first_mark_at + nth * RECOGNITION_BYTES.max(volume.sector_bytes);
        disc.bytes
            .resize(disc.bytes.len().max(at + RECOGNITION_BYTES), 0);
        disc.bytes[at..at + 7].copy_from_slice(&[&[0], &name[..], &[1]].concat());
    }
    let block = volume.sector_bytes;
    let set = disc.metadata_blocks(2 * block);
    let root = disc.metadata_blocks(1);
    disc.put_directory(root, root, nodes, A_DIRECTORY);
    let mut body = STAMP.to_vec();
    body.extend([3, 0, 3, 0, 1, 0, 0, 0, 1, 0, 0, 0]);
    body.resize(32, 0);
    body.extend([characters(), text_field("VOLUME", 128), characters()].concat());
    body.extend(text_field("SET", 32));
    body.resize(384, 0);
    body.extend(long(block, root, disc.metadata_partition()));
    body.extend(entity("*OSTA UDF Compliant"));
    body.resize(496, 0);
    disc.put_metadata(set, &tagged(FILE_SET, &body, set));
    disc.put_metadata(set + 1, &tagged(TERMINATOR, &[0; 496], set + 1));
    disc.put_the_table_of_the_partition();

    let end = disc.bytes.len().div_ceil(block);
    let blocks = end - PARTITION_SECTOR;
    for (nth, descriptor) in disc
        .sequence(MAIN_SEQUENCE_SECTOR, blocks)
        .iter()
        .enumerate()
    {
        disc.put_sector(MAIN_SEQUENCE_SECTOR + nth, descriptor);
    }
    let mut integrity = [&STAMP[..], &low_32(1), &[0; 40]].concat();
    integrity.extend([low_32(1), low_32(46), low_32(0), low_32(blocks)].concat());
    integrity.extend(entity("*debar"));
    integrity.resize(118, 0);
    disc.put_sector(INTEGRITY_SECTOR, &tagged(9, &integrity, INTEGRITY_SECTOR));
    disc.put_sector(
        INTEGRITY_SECTOR + 1,
        &tagged(TERMINATOR, &[0; 496], INTEGRITY_SECTOR + 1),
    );
    let is_virtual = matches!(
        volume.partition,
        PartitionKind::Virtual | PartitionKind::VirtualByTheFirstRevision
    );
    let reserve = if volume.reserve_sequence && !is_virtual {
        for (nth, descriptor) in disc.sequence(end, blocks).iter().enumerate() {
            disc.put_sector(end + nth, descriptor);
        }
        end
    } else {
        MAIN_SEQUENCE_SECTOR
    };
    let mut anchor = [
        extent(6 * block, MAIN_SEQUENCE_SECTOR),
        extent(6 * block, reserve),
    ]
    .concat();
    anchor.resize(496, 0);
    disc.put_sector(ANCHOR_SECTOR, &tagged(2, &anchor, ANCHOR_SECTOR));
    if volume.reserve_sequence && !is_virtual {
        let last = disc.bytes.len() / block;
        disc.put_sector(last, &tagged(2, &anchor, last));
    }
    disc.bytes
}

pub fn udf_image(volume: Volume, nodes: &[UdfNode]) -> Vec<u8> {
    udf_volume_put_on(&[], volume, MARK_AT, nodes)
}
