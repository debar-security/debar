use std::collections::BTreeMap;

pub const SECTOR_BYTES: usize = 2048;
pub const FIRST_DESCRIPTOR_AT: usize = 16 * SECTOR_BYTES;
pub const DIRECTORY: u8 = 2;
pub const GOES_ON: u8 = 0x80;
const DESCRIPTOR_BLOCK: usize = 16;
const TERMINATOR: u8 = 0xff;
const PRIMARY: u8 = 1;
const SUPPLEMENTARY: u8 = 2;
const JOLIET_ESCAPE: &[u8] = b"%/E";
const BOOT_SYSTEM: &[u8] = b"EL TORITO SPECIFICATION";

#[derive(Debug, Clone, Copy, Default)]
pub struct Fields {
    pub flags: u8,
    pub file_unit: u8,
    pub gap: u8,
    pub attribute_blocks: u8,
    pub placed: Option<(u32, u32)>,
}

#[derive(Debug, Clone)]
pub enum Node {
    File {
        name: String,
        contents: Vec<u8>,
        fields: Fields,
    },
    Directory {
        name: String,
        nodes: Vec<Self>,
    },
}

impl Node {
    pub fn file(name: &str, contents: &[u8]) -> Self {
        Self::file_with(name, contents, Fields::default())
    }

    pub fn file_with(name: &str, contents: &[u8], fields: Fields) -> Self {
        Self::File {
            name: name.to_owned(),
            contents: contents.to_vec(),
            fields,
        }
    }

    pub fn directory(name: &str, nodes: Vec<Self>) -> Self {
        Self::Directory {
            name: name.to_owned(),
            nodes,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Contents {
    pub primary: Vec<Node>,
    pub joliet: Vec<Node>,
    pub boot_image: Option<Vec<u8>>,
    pub sectors_after_the_descriptors: usize,
}

#[derive(Debug, Clone, Copy)]
enum Names {
    Bytes,
    Wide,
}

pub fn stored_twice(value: u32) -> Vec<u8> {
    [value.to_le_bytes(), value.to_be_bytes()].concat()
}

fn short_stored_twice(value: u16) -> Vec<u8> {
    [value.to_le_bytes(), value.to_be_bytes()].concat()
}

pub fn record(name: &[u8], extent: u32, size: u32, fields: Fields) -> Vec<u8> {
    let mut bytes = vec![0, fields.attribute_blocks];
    bytes.extend(stored_twice(extent));
    bytes.extend(stored_twice(size));
    bytes.extend([126, 12, 23, 10, 0, 0, 0]);
    bytes.extend([fields.flags, fields.file_unit, fields.gap]);
    bytes.extend(short_stored_twice(1));
    bytes.push(u8::try_from(name.len()).unwrap());
    bytes.extend(name);
    if bytes.len() % 2 == 1 {
        bytes.push(0);
    }
    bytes[0] = u8::try_from(bytes.len()).unwrap();
    bytes
}

struct Disc {
    bytes: Vec<u8>,
    contents_placed: BTreeMap<Vec<u8>, u32>,
}

impl Disc {
    fn taken(&mut self, length: usize) -> u32 {
        let block = self.bytes.len() / SECTOR_BYTES;
        self.bytes.resize(
            self.bytes.len() + length.next_multiple_of(SECTOR_BYTES).max(SECTOR_BYTES),
            0,
        );
        u32::try_from(block).unwrap()
    }

    fn put(&mut self, block: u32, bytes: &[u8]) {
        let at = usize::try_from(block).unwrap() * SECTOR_BYTES;
        self.bytes[at..at + bytes.len()].copy_from_slice(bytes);
    }

    fn placed(&mut self, contents: &[u8]) -> u32 {
        if let Some(block) = self.contents_placed.get(contents) {
            return *block;
        }
        let block = self.taken(contents.len());
        self.put(block, contents);
        self.contents_placed.insert(contents.to_vec(), block);
        block
    }
}

struct PlannedDirectory<'n> {
    name: Vec<u8>,
    nodes: &'n [Node],
    parent: usize,
    block: u32,
    sectors: usize,
}

fn stored_name(name: &str, names: Names) -> Vec<u8> {
    match names {
        Names::Bytes => name.as_bytes().to_vec(),
        Names::Wide => name.encode_utf16().flat_map(u16::to_be_bytes).collect(),
    }
}

fn sectors_for(nodes: &[Node], names: Names) -> usize {
    let lengths = nodes.iter().map(|node| {
        let (Node::File { name, .. } | Node::Directory { name, .. }) = node;
        record(&stored_name(name, names), 0, 0, Fields::default()).len()
    });
    let mut sectors = 1;
    let mut used = 2 * 34;
    for length in lengths {
        if used + length > SECTOR_BYTES {
            sectors += 1;
            used = 0;
        }
        used += length;
    }
    sectors
}

fn planned<'n>(disc: &mut Disc, nodes: &'n [Node], names: Names) -> Vec<PlannedDirectory<'n>> {
    let mut directories = vec![PlannedDirectory {
        name: vec![0],
        nodes,
        parent: 0,
        block: 0,
        sectors: sectors_for(nodes, names),
    }];
    let mut at = 0;
    while at < directories.len() {
        let sectors = directories[at].sectors;
        directories[at].block = disc.taken(sectors * SECTOR_BYTES);
        for node in directories[at].nodes {
            if let Node::Directory { name, nodes } = node {
                directories.push(PlannedDirectory {
                    name: stored_name(name, names),
                    nodes,
                    parent: at,
                    block: 0,
                    sectors: sectors_for(nodes, names),
                });
            }
        }
        at += 1;
    }
    directories
}

fn itself(directory: &PlannedDirectory<'_>, name: &[u8]) -> Vec<u8> {
    record(
        name,
        directory.block,
        u32::try_from(directory.sectors * SECTOR_BYTES).unwrap(),
        Fields {
            flags: DIRECTORY,
            ..Fields::default()
        },
    )
}

fn written(disc: &mut Disc, directories: &[PlannedDirectory<'_>], names: Names) {
    for (place, directory) in directories.iter().enumerate() {
        let mut children = directories
            .iter()
            .enumerate()
            .filter(|(child, planned)| *child > 0 && planned.parent == place)
            .map(|(_, planned)| planned);
        let mut listing = itself(directory, &[0]);
        listing.extend(itself(&directories[directory.parent], &[1]));
        for node in directory.nodes {
            let stored = match node {
                Node::Directory { .. } => {
                    let child = children.next().unwrap();
                    itself(child, &child.name)
                }
                Node::File {
                    name,
                    contents,
                    fields,
                } => {
                    let (extent, size) = fields.placed.unwrap_or_else(|| {
                        (
                            disc.placed(contents) - u32::from(fields.attribute_blocks),
                            u32::try_from(contents.len()).unwrap(),
                        )
                    });
                    record(&stored_name(name, names), extent, size, *fields)
                }
            };
            let used = listing.len() % SECTOR_BYTES;
            if used + stored.len() > SECTOR_BYTES {
                listing.resize(listing.len() + SECTOR_BYTES - used, 0);
            }
            listing.extend(stored);
        }
        disc.put(directory.block, &listing);
    }
}

fn path_table(directories: &[PlannedDirectory<'_>], stored: fn(u32) -> [u8; 4]) -> Vec<u8> {
    let mut table = Vec::new();
    for directory in directories {
        table.push(u8::try_from(directory.name.len()).unwrap());
        table.push(0);
        table.extend(stored(directory.block));
        let parent = stored(u32::try_from(directory.parent + 1).unwrap());
        table.extend(if parent[0] == 0 {
            &parent[2..]
        } else {
            &parent[..2]
        });
        table.extend(&directory.name);
        if directory.name.len() % 2 == 1 {
            table.push(0);
        }
    }
    table
}

pub fn descriptor(kind: u8, escape: &[u8], root: &[u8]) -> Vec<u8> {
    let mut descriptor = vec![0; SECTOR_BYTES];
    descriptor[0] = kind;
    descriptor[1..7].copy_from_slice(b"CD001\x01");
    if matches!(kind, PRIMARY | SUPPLEMENTARY) {
        descriptor[8..72].fill(b' ');
        descriptor[88..88 + escape.len()].copy_from_slice(escape);
        descriptor[120..124].copy_from_slice(&short_stored_twice(1));
        descriptor[124..128].copy_from_slice(&short_stored_twice(1));
        descriptor[128..132].copy_from_slice(&short_stored_twice(2048));
        descriptor[156..156 + root.len()].copy_from_slice(root);
        descriptor[881] = 1;
    }
    descriptor
}

fn tree(disc: &mut Disc, kind: u8, escape: &[u8], nodes: &[Node], names: Names) -> Vec<u8> {
    let tables = [disc.taken(1), disc.taken(1)];
    let directories = planned(disc, nodes, names);
    written(disc, &directories, names);
    let low_byte_first = path_table(&directories, u32::to_le_bytes);
    disc.put(tables[0], &low_byte_first);
    disc.put(tables[1], &path_table(&directories, u32::to_be_bytes));
    let mut descriptor = descriptor(kind, escape, &itself(&directories[0], &[0]));
    descriptor[132..140]
        .copy_from_slice(&stored_twice(u32::try_from(low_byte_first.len()).unwrap()));
    descriptor[140..144].copy_from_slice(&tables[0].to_le_bytes());
    descriptor[148..152].copy_from_slice(&tables[1].to_be_bytes());
    descriptor
}

fn boot_record(disc: &mut Disc, image: &[u8]) -> Vec<u8> {
    let catalog = disc.taken(1);
    let block = disc.taken(image.len());
    disc.put(block, image);
    let mut entries = vec![0; 64];
    entries[0] = 1;
    entries[28..32].copy_from_slice(&[0xaa, 0x55, 0x55, 0xaa]);
    entries[32] = 0x88;
    entries[38..40].copy_from_slice(&4u16.to_le_bytes());
    entries[40..44].copy_from_slice(&block.to_le_bytes());
    disc.put(catalog, &entries);
    let mut record = descriptor(0, b"", b"");
    record[7..7 + BOOT_SYSTEM.len()].copy_from_slice(BOOT_SYSTEM);
    record[71..75].copy_from_slice(&catalog.to_le_bytes());
    record
}

pub fn iso_9660_image(contents: &Contents) -> Vec<u8> {
    let descriptors =
        2 + usize::from(contents.boot_image.is_some()) + usize::from(!contents.joliet.is_empty());
    let mut disc = Disc {
        bytes: vec![
            0;
            (DESCRIPTOR_BLOCK + descriptors + contents.sectors_after_the_descriptors)
                * SECTOR_BYTES
        ],
        contents_placed: BTreeMap::new(),
    };
    let mut written = vec![tree(
        &mut disc,
        PRIMARY,
        b"",
        &contents.primary,
        Names::Bytes,
    )];
    if let Some(image) = &contents.boot_image {
        written.push(boot_record(&mut disc, image));
    }
    if !contents.joliet.is_empty() {
        written.push(tree(
            &mut disc,
            SUPPLEMENTARY,
            JOLIET_ESCAPE,
            &contents.joliet,
            Names::Wide,
        ));
    }
    written.push(descriptor(TERMINATOR, b"", b""));
    let blocks = u32::try_from(disc.bytes.len() / SECTOR_BYTES).unwrap();
    for (block, mut descriptor) in (16u32..).zip(written) {
        if matches!(descriptor[0], PRIMARY | SUPPLEMENTARY) {
            descriptor[80..88].copy_from_slice(&stored_twice(blocks));
        }
        disc.put(block, &descriptor);
    }
    disc.bytes
}

pub fn in_raw_sectors(image: &[u8], sector_bytes: usize, header_bytes: usize) -> Vec<u8> {
    image
        .chunks(SECTOR_BYTES)
        .flat_map(|sector| {
            let mut raw = vec![0xee; sector_bytes];
            raw[header_bytes..header_bytes + sector.len()].copy_from_slice(sector);
            raw
        })
        .collect()
}

pub fn shared_out_between_a_plain_and_a_raw_volume(
    content: &[u8],
    of_each: usize,
    whose: fn(usize) -> usize,
) -> Vec<u8> {
    const ROOT: usize = 24;
    const FILE: usize = 40;
    const RAW_SECTOR_BYTES: usize = 2_352;
    const RAW_STARTS_AT: usize = 100 * SECTOR_BYTES - DESCRIPTOR_BLOCK * RAW_SECTOR_BYTES;
    const CONTENT_AT: usize = RAW_STARTS_AT + 60 * RAW_SECTOR_BYTES;
    let mut image = vec![0; 400 * SECTOR_BYTES];
    image[CONTENT_AT..CONTENT_AT + content.len()].copy_from_slice(content);
    for (volume, (starts_at, sector_bytes)) in
        [(0, SECTOR_BYTES), (RAW_STARTS_AT, RAW_SECTOR_BYTES)]
            .into_iter()
            .enumerate()
    {
        let directory = |name: &[u8]| {
            let fields = Fields {
                flags: DIRECTORY,
                ..Fields::default()
            };
            record(
                name,
                u32::try_from(ROOT).unwrap(),
                u32::try_from(SECTOR_BYTES).unwrap(),
                fields,
            )
        };
        let file = b"a file".repeat(10);
        let named = |name: &str| {
            record(
                name.as_bytes(),
                u32::try_from(FILE).unwrap(),
                u32::try_from(file.len()).unwrap(),
                Fields::default(),
            )
        };
        let mut listed = [directory(&[0]), directory(&[1]), named("F.TXT;1")].concat();
        for nth in (0..content.len() / of_each).filter(|nth| whose(*nth) == volume) {
            let into_the_volume = CONTENT_AT + nth * of_each - starts_at;
            let mut going_on = b"CE\x1c\x01".to_vec();
            for value in [
                into_the_volume / sector_bytes,
                into_the_volume % sector_bytes,
                of_each,
            ] {
                going_on.extend(stored_twice(u32::try_from(value).unwrap()));
            }
            let mut listed_file = named(&format!("F{nth:03}.TXT;1"));
            listed_file.extend(going_on);
            listed_file.resize(listed_file.len().next_multiple_of(2), 0);
            listed_file[0] = u8::try_from(listed_file.len()).unwrap();
            listed.extend(listed_file);
        }
        assert!(listed.len() <= SECTOR_BYTES);
        for (sector, bytes) in [
            (DESCRIPTOR_BLOCK, descriptor(PRIMARY, b"", &directory(&[0]))),
            (DESCRIPTOR_BLOCK + 1, descriptor(TERMINATOR, b"", b"")),
            (ROOT, listed),
            (FILE, file),
        ] {
            let at = starts_at + sector * sector_bytes;
            image[at..at + bytes.len()].copy_from_slice(&bytes);
        }
    }
    image
}

#[derive(Debug, Clone, Copy)]
pub enum OrderOnTheDisc {
    Ascending,
    Descending,
    Scattered,
}

pub fn a_disc_of(files: usize, order: OrderOnTheDisc, left_beside: bool) -> Vec<u8> {
    let root_at = 24;
    let files_at = 1000;
    let directory = Fields {
        flags: DIRECTORY,
        ..Fields::default()
    };
    let mut stored = vec![
        record(&[0], root_at, 0, directory),
        record(&[1], root_at, 0, directory),
    ];
    for nth in 0..files {
        let place = match order {
            OrderOnTheDisc::Ascending => nth,
            OrderOnTheDisc::Descending => files - 1 - nth,
            OrderOnTheDisc::Scattered => nth * 7919 % files,
        };
        let length = if left_beside && place % 2 == 0 {
            2018
        } else {
            1
        };
        let sector = u32::try_from(files_at + place).unwrap();
        stored.push(record(
            format!("F{nth}").as_bytes(),
            sector,
            length,
            Fields::default(),
        ));
    }
    let mut records = Vec::new();
    for one in stored {
        if records.len() % SECTOR_BYTES + one.len() > SECTOR_BYTES {
            records.resize(records.len().next_multiple_of(SECTOR_BYTES), 0);
        }
        records.extend(one);
    }
    records.resize(records.len().next_multiple_of(SECTOR_BYTES), 0);
    let length = u32::try_from(records.len()).unwrap();
    let root = record(&[0], root_at, length, directory);
    records[..34].copy_from_slice(&root);
    records[34..68].copy_from_slice(&record(&[1], root_at, length, directory));
    let mut disc = vec![0u8; (files_at + files + 2) * SECTOR_BYTES];
    let volume = descriptor(PRIMARY, b"", &root);
    disc[FIRST_DESCRIPTOR_AT..FIRST_DESCRIPTOR_AT + volume.len()].copy_from_slice(&volume);
    let end = descriptor(TERMINATOR, b"", b"");
    disc[17 * SECTOR_BYTES..17 * SECTOR_BYTES + end.len()].copy_from_slice(&end);
    let root_starts_at = usize::try_from(root_at).unwrap() * SECTOR_BYTES;
    assert!(root_starts_at + records.len() <= files_at * SECTOR_BYTES);
    disc[root_starts_at..root_starts_at + records.len()].copy_from_slice(&records);
    for place in 0..files {
        let at = (files_at + place) * SECTOR_BYTES;
        disc[at] = 1;
        if left_beside && place % 2 == 1 {
            for (nth, byte) in (1..).zip(&mut disc[at - 30..at + 61]) {
                *byte = nth;
            }
            disc[at] = 0;
        }
    }
    disc
}
