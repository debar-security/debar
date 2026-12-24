#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "builders/iso_9660_image.rs"]
#[allow(dead_code)]
mod iso_9660_image;
#[path = "builders/udf_image.rs"]
#[allow(dead_code)]
mod udf_image;
#[path = "builders/work_cost.rs"]
#[allow(dead_code)]
mod work_cost;

use udf_image::tagged;
use work_cost::Shape;

const FILE_TYPES: &str = "\
1:0,32768:004245413031:UDF:CL_TYPE_ANY:CL_TYPE_UDF
1:*:014344303031{2043-2443}4344303031:ISO9660:CL_TYPE_ANY:CL_TYPE_ISO9660
";
const SECTOR: usize = 2048;
const FIRST_SEQUENCE: usize = 40;
const DESCRIPTORS_BEFORE_THE_ANCHOR: usize = 200;
const ANCHOR: usize = 256;
const PARTITION: usize = 300;
const FILE_SET: usize = 0;
const ROOT: usize = 1;
const FIRST_FREE: usize = 2;
const FILE_ENTRY: u16 = 261;
const EXTENDED_FILE_ENTRY: u16 = 266;
const IDENTIFIER: u16 = 257;
const MORE_EXTENTS: u16 = 258;
const INDIRECT_ENTRY: u16 = 259;
const SEQUENCE_GOES_ON: u16 = 3;
const A_FILE: u8 = 5;
const A_DIRECTORY: u8 = 4;
const A_STREAM_DIRECTORY: u8 = 13;
const A_VIRTUAL_TABLE: u8 = 248;
const SHORT: u8 = 0;
const EMBEDDED: u8 = 3;
const NAMES_A_FILE: u8 = 0;
const NAMES_A_DIRECTORY: u8 = 2;
const NAMES_A_DELETED_FILE: u8 = 4;
const NAMES_THE_PARENT: u8 = 10;
const NOWHERE: usize = 900_000;
const EXTENTS_IN_A_LIST: usize = 230;
const MAPS_IN_A_DESCRIPTOR: usize = 268;
const NONE: [u8; 4] = [0xff; 4];

#[derive(Clone)]
struct Sequence {
    partitions: Vec<(usize, usize)>,
    volumes: Vec<Vec<u8>>,
}

struct Disc {
    bytes: Vec<u8>,
    next: usize,
    places: Option<Vec<usize>>,
    sector_bytes: usize,
    sequence: Sequence,
    names: Vec<Vec<u8>>,
}

fn low_32(value: usize) -> [u8; 4] {
    u32::try_from(value).unwrap().to_le_bytes()
}

fn low_16(value: usize) -> [u8; 2] {
    u16::try_from(value).unwrap().to_le_bytes()
}

fn short(length: usize, block: usize) -> Vec<u8> {
    [low_32(length), low_32(block)].concat()
}

fn entity(name: &[u8]) -> Vec<u8> {
    let mut stored = [&[0], name].concat();
    stored.resize(32, 0);
    stored[24..26].copy_from_slice(&[2, 1]);
    stored
}

fn plain_map(number: usize) -> Vec<u8> {
    [&[1, 6, 1, 0][..], &low_16(number)].concat()
}

fn named_map(name: &[u8], rest: &[u8]) -> Vec<u8> {
    let mut map = [&[2, 64, 0, 0][..], &entity(name), &[1, 0, 0, 0], rest].concat();
    map.resize(64, 0);
    map
}

fn virtual_map() -> Vec<u8> {
    named_map(b"*UDF Virtual Partition", &[])
}

fn metadata_map(file: usize, mirror: usize) -> Vec<u8> {
    let files = [low_32(file), low_32(mirror), NONE].concat();
    named_map(b"*UDF Metadata Partition", &files)
}

fn sparable_map(blocks_of_a_packet: usize, table: usize) -> Vec<u8> {
    let rest = [
        &low_16(blocks_of_a_packet)[..],
        &[1, 0],
        &low_32(SECTOR),
        &low_32(table),
    ]
    .concat();
    named_map(b"*UDF Sparable Partition", &rest)
}

fn partition_descriptor((number, start): (usize, usize), at: usize) -> Vec<u8> {
    let mut body = [&[0; 4][..], &[1, 0], &low_16(number), &[0; 160]].concat();
    body.extend([low_32(1), low_32(start), low_32(100_000)].concat());
    body.resize(496, 0);
    tagged(5, &body, at)
}

fn volume_descriptor(maps: &[u8], sector_bytes: usize, partition: usize, at: usize) -> Vec<u8> {
    let mut body = vec![0; 196];
    body.extend(low_32(sector_bytes));
    body.extend(entity(b"*OSTA UDF Compliant"));
    body.extend(
        [
            &short(sector_bytes, FILE_SET)[..],
            &low_16(partition),
            &[0; 6],
        ]
        .concat(),
    );
    body.extend([low_32(maps.len()), low_32(1)].concat());
    body.resize(424, 0);
    body.extend(maps);
    tagged(6, &body, at)
}

fn virtual_table(before: [u8; 4], places: &[usize]) -> Vec<u8> {
    let mut table = vec![0; 152];
    table[0] = 152;
    table[132..136].copy_from_slice(&before);
    table.extend(places.iter().flat_map(|place| low_32(*place)));
    table
}

fn sparing_table(packets: &[(usize, usize)], at: usize) -> Vec<u8> {
    let mut body = entity(b"*UDF Sparing Table");
    body.extend([&low_16(packets.len())[..], &[0; 2], &low_32(1)].concat());
    for (first_block, lies_at) in packets {
        body.extend(short(*first_block, *lies_at));
    }
    tagged(0, &body, at)
}

struct Entry<'e> {
    kind: u8,
    length: usize,
    form: u8,
    holds: &'e [u8],
    streams: Option<usize>,
}

impl Entry<'_> {
    fn stored_at(&self, block: usize, partition: usize) -> Vec<u8> {
        let mut body = vec![0, 0, 0, 0, 4, 0, 0, 0, 1, 0, 0, self.kind];
        body.resize(18, 0);
        body.extend([self.form, 0]);
        body.resize(40, 0);
        body.extend([&low_32(self.length)[..], &[0; 4]].concat());
        let (identifier, lengths_at) = match self.streams {
            None => (FILE_ENTRY, 152),
            Some(streams) => {
                body.extend([&low_32(self.length)[..], &[0; 4]].concat());
                body.resize(136, 0);
                body.extend([&short(SECTOR, streams)[..], &low_16(partition), &[0; 6]].concat());
                (EXTENDED_FILE_ENTRY, 192)
            }
        };
        body.resize(lengths_at, 0);
        body.extend([low_32(0), low_32(self.holds.len())].concat());
        body.extend(self.holds);
        tagged(identifier, &body, block)
    }
}

impl Disc {
    fn of_sectors(sector_bytes: usize) -> Self {
        Self {
            bytes: Vec::new(),
            next: FIRST_FREE,
            places: None,
            sector_bytes,
            sequence: Sequence {
                partitions: vec![(0, PARTITION)],
                volumes: vec![plain_map(0)],
            },
            names: Vec::new(),
        }
    }

    fn new() -> Self {
        Self::of_sectors(SECTOR)
    }

    fn through_a_virtual_table() -> Self {
        let mut disc = Self::new();
        disc.places = Some(vec![0, 0]);
        disc.sequence.volumes = vec![[plain_map(0), virtual_map()].concat()];
        disc
    }

    fn partition_of_names(&self) -> usize {
        usize::from(self.places.is_some())
    }

    fn put_sector(&mut self, sector: usize, bytes: &[u8]) {
        let at = sector * self.sector_bytes;
        let end = (at + bytes.len()).next_multiple_of(self.sector_bytes);
        if self.bytes.len() < end {
            self.bytes.resize(end, 0);
        }
        self.bytes[at..at + bytes.len()].copy_from_slice(bytes);
    }

    fn put(&mut self, block: usize, bytes: &[u8]) {
        self.put_sector(PARTITION + block, bytes);
    }

    fn blocks(&mut self, count: usize) -> usize {
        let first = self.next;
        self.next += count;
        first
    }

    fn put_an_entry(&mut self, entry: &Entry<'_>) -> usize {
        let lies_at = self.blocks(1);
        let partition = self.partition_of_names();
        let named = self.places.as_mut().map_or(lies_at, |places| {
            places.push(lies_at);
            places.len() - 1
        });
        self.put(lies_at, &entry.stored_at(named, partition));
        named
    }

    fn file(&mut self, length: usize, extents: &[u8]) -> usize {
        self.put_an_entry(&Entry {
            kind: A_FILE,
            length,
            form: SHORT,
            holds: extents,
            streams: None,
        })
    }

    fn embedded(&mut self, nth: usize) -> usize {
        let content = format!("{nth:020}");
        self.put_an_entry(&Entry {
            kind: A_FILE,
            length: content.len(),
            form: EMBEDDED,
            holds: content.as_bytes(),
            streams: None,
        })
    }

    fn directory(&mut self, length: usize, first_block: usize) -> usize {
        self.put_an_entry(&Entry {
            kind: A_DIRECTORY,
            length,
            form: SHORT,
            holds: &short(length, first_block),
            streams: None,
        })
    }

    fn identifier(&self, entry: usize, length: usize, characteristics: u8) -> Vec<u8> {
        let has_a_name = characteristics & NAMES_THE_PARENT != NAMES_THE_PARENT;
        let mut body = vec![1, 0, characteristics, if has_a_name { 2 } else { 0 }];
        body.extend(short(length, entry));
        body.extend(low_16(self.partition_of_names()));
        body.extend([0; 8]);
        if has_a_name {
            body.extend(b"\x08x");
        }
        body.resize((16 + body.len()).next_multiple_of(4) - 16, 0);
        tagged(IDENTIFIER, &body, 0)
    }

    fn name(&mut self, entry: usize, characteristics: u8) {
        let name = self.identifier(entry, self.sector_bytes, characteristics);
        self.names.push(name);
    }

    fn files(mut self, count: usize) -> Self {
        for nth in 0..count {
            let entry = self.embedded(nth);
            self.name(entry, NAMES_A_FILE);
        }
        self
    }

    fn chained(&mut self, extents: &[Vec<u8>]) -> Vec<u8> {
        let mut goes_on = Vec::new();
        let lists: Vec<_> = extents.chunks(EXTENTS_IN_A_LIST).collect();
        for list in lists[1..].iter().rev() {
            let list = [list.concat(), goes_on].concat();
            let block = self.blocks(1);
            let body = [&low_32(0)[..], &low_32(list.len()), &list].concat();
            self.put(block, &tagged(MORE_EXTENTS, &body, block));
            goes_on = short(self.sector_bytes | 3 << 30, block);
        }
        [lists[0].concat(), goes_on].concat()
    }

    fn sparing(&mut self, packets: &[(usize, usize)], blocks_of_a_packet: usize) -> Vec<u8> {
        let table = PARTITION + self.blocks(packets.len() / 200 + 2);
        self.put_sector(table, &sparing_table(packets, table));
        sparable_map(blocks_of_a_packet, table)
    }

    fn put_a_virtual_table(&mut self, table: &[u8]) -> usize {
        let first = self.blocks(table.len().div_ceil(SECTOR));
        self.put(first, table);
        let entry = self.blocks(1);
        let of_the_table = Entry {
            kind: A_VIRTUAL_TABLE,
            length: table.len(),
            form: SHORT,
            holds: &short(table.len(), first),
            streams: None,
        };
        self.put(entry, &of_the_table.stored_at(entry, 0));
        entry
    }

    fn put_the_tree(&mut self) {
        let partition = self.partition_of_names();
        let listing = self.names.concat();
        let first = self.blocks(listing.len().div_ceil(self.sector_bytes).max(1));
        self.put(first, &listing);
        let extents = [&short(listing.len(), first)[..], &low_16(0), &[0; 6]].concat();
        let root = Entry {
            kind: A_DIRECTORY,
            length: listing.len(),
            form: 1,
            holds: &extents,
            streams: None,
        };
        self.put(ROOT, &root.stored_at(ROOT, partition));
        let mut set = vec![0; 384];
        set.extend(
            [
                &short(self.sector_bytes, ROOT)[..],
                &low_16(partition),
                &[0; 6],
            ]
            .concat(),
        );
        set.resize(496, 0);
        self.put(FILE_SET, &tagged(256, &set, FILE_SET));
        if let Some(places) = &mut self.places {
            places[FILE_SET] = FILE_SET;
            places[ROOT] = ROOT;
        }
    }

    fn stored(mut self) -> Vec<u8> {
        self.put_the_tree();
        if let Some(places) = self.places.clone() {
            let table = virtual_table(NONE, &places);
            self.put_a_virtual_table(&table);
        }
        self.described()
    }

    fn described(mut self) -> Vec<u8> {
        let Sequence {
            partitions,
            volumes,
        } = self.sequence.clone();
        let count = partitions.len() + volumes.len() + 1;
        let first = if count < DESCRIPTORS_BEFORE_THE_ANCHOR {
            FIRST_SEQUENCE
        } else {
            self.bytes.len() / self.sector_bytes
        };
        let mut at = first;
        for partition in partitions {
            self.put_sector(at, &partition_descriptor(partition, at));
            at += 1;
        }
        let partition = self.partition_of_names();
        for maps in volumes {
            let descriptor = volume_descriptor(&maps, self.sector_bytes, partition, at);
            self.put_sector(at, &descriptor);
            at += 1;
        }
        self.put_sector(at, &tagged(8, &[0; 496], at));
        self.anchored(first, count)
    }

    fn anchored(mut self, sequence: usize, sectors: usize) -> Vec<u8> {
        for (nth, name) in [b"BEA01", b"NSR02", b"TEA01"].iter().enumerate() {
            let at = 32_768 + nth * SECTOR.max(self.sector_bytes);
            self.bytes[at..at + 7].copy_from_slice(&[&[0], &name[..], &[1]].concat());
        }
        let mut body = short(sectors * self.sector_bytes, sequence);
        body.resize(496, 0);
        self.put_sector(ANCHOR, &tagged(2, &body, ANCHOR));
        self.bytes
    }

    fn sequenced(mut self, partitions: Vec<(usize, usize)>, volumes: Vec<Vec<u8>>) -> Vec<u8> {
        self.sequence = Sequence {
            partitions,
            volumes,
        };
        self.stored()
    }
}

fn numbered(count: usize) -> Vec<(usize, usize)> {
    (0..count).map(|nth| (nth, PARTITION)).collect()
}

fn placed_apart(count: usize) -> Vec<(usize, usize)> {
    (0..count).map(|nth| (0, PARTITION + nth)).collect()
}

fn directory_of(listing: &[u8]) -> Vec<u8> {
    let mut disc = Disc::new();
    let first = disc.blocks(listing.len().div_ceil(SECTOR));
    disc.put(first, listing);
    let entry = disc.directory(listing.len(), first);
    disc.name(entry, NAMES_A_DIRECTORY);
    disc.stored()
}

fn shapes_of_directories() -> Vec<Shape> {
    vec![
        Shape::new("entries that hold their content", 100, |count| {
            Disc::new().files(count).stored()
        }),
        Shape::new("entries in blocks of 32768 bytes", 20, |count| {
            Disc::of_sectors(32_768).files(count).stored()
        }),
        Shape::new("directories of bytes no identifier begins", 40, |count| {
            directory_of(&vec![0x55; count * SECTOR])
        }),
        Shape::new("names of deleted files that lie nowhere", 2_000, |count| {
            let mut disc = Disc::new();
            for nth in 0..count {
                disc.name(NOWHERE + nth, NAMES_A_DELETED_FILE);
            }
            disc.stored()
        }),
        Shape::new("names of one entry", 2_000, |count| {
            let mut disc = Disc::new().files(1);
            let name = disc.names[0].clone();
            disc.names.resize(count, name);
            disc.stored()
        }),
        Shape::new("names of a parent", 2_000, |count| {
            let mut disc = Disc::new().files(1);
            for _ in 0..count {
                disc.name(ROOT, NAMES_THE_PARENT);
            }
            disc.stored()
        }),
        Shape::new("directories that share their blocks", 40, |count| {
            let mut disc = Disc::new();
            let first = disc.blocks(count);
            let name = disc.identifier(ROOT, SECTOR, NAMES_A_DIRECTORY);
            let listing = name.repeat(count * SECTOR / name.len() + 1);
            disc.put(first, &listing[..count * SECTOR]);
            for nth in 0..count {
                let entry = disc.directory((count - nth) * SECTOR, first + nth);
                disc.name(entry, NAMES_A_DIRECTORY);
            }
            disc.stored()
        }),
        Shape::new("names whose extents hold every entry", 100, |count| {
            let mut disc = Disc::new();
            let entries: Vec<_> = (0..count).map(|nth| disc.embedded(nth)).collect();
            for nth in 0..count {
                let entry = entries[nth * 2 % count];
                let name = disc.identifier(entry, count * SECTOR, NAMES_A_FILE);
                disc.names.push(name);
            }
            disc.stored()
        }),
        Shape::new("entries that lead to the next", 400, |count| {
            let mut disc = Disc::new();
            let first = disc.blocks(count);
            for block in first..first + count {
                let body = [&[0; 20][..], &short(SECTOR, block + 1), &[0; 8]].concat();
                disc.put(block, &tagged(INDIRECT_ENTRY, &body, block));
            }
            disc.embedded(0);
            disc.name(first, NAMES_A_FILE);
            disc.stored()
        }),
        Shape::new("files of streams", 100, |count| {
            let mut disc = Disc::new();
            let stream = disc.embedded(0);
            let listing = disc.identifier(stream, SECTOR, NAMES_A_FILE);
            let streams = disc.put_an_entry(&Entry {
                kind: A_STREAM_DIRECTORY,
                length: listing.len(),
                form: EMBEDDED,
                holds: &listing,
                streams: None,
            });
            for nth in 0..count {
                let content = format!("{nth:030}");
                let entry = disc.put_an_entry(&Entry {
                    kind: A_FILE,
                    length: content.len(),
                    form: EMBEDDED,
                    holds: content.as_bytes(),
                    streams: Some(streams),
                });
                disc.name(entry, NAMES_A_FILE);
            }
            disc.stored()
        }),
    ]
}

fn with_an_empty_iso_9660_volume_beside_it(mut image: Vec<u8>) -> Vec<u8> {
    let (descriptors, root) = (19, 21);
    let directory = iso_9660_image::Fields {
        flags: iso_9660_image::DIRECTORY,
        ..iso_9660_image::Fields::default()
    };
    let itself = iso_9660_image::record(&[0], 21, 2_048, directory);
    let parent = iso_9660_image::record(&[1], 21, 2_048, directory);
    for (sector, stored) in [
        (descriptors, iso_9660_image::descriptor(1, b"", &itself)),
        (descriptors + 1, iso_9660_image::descriptor(0xff, b"", b"")),
        (root, [itself, parent].concat()),
    ] {
        let at = sector * SECTOR;
        image[at..at + stored.len()].copy_from_slice(&stored);
    }
    image
}

fn shapes_of_files_two_volumes_find() -> Vec<Shape> {
    [("in one piece", 1), ("in pieces", 2)]
        .map(|(lies, pieces)| {
            let name = format!("files {lies} beside a second volume");
            Shape::new(name.leak(), 1_000, move |count| {
                let mut disc = Disc::new();
                for _ in 0..count {
                    let first = disc.blocks(2 * pieces);
                    let extents: Vec<_> = (0..pieces)
                        .map(|nth| {
                            disc.put(
                                first + 2 * nth,
                                format!("{first:08}").repeat(256).as_bytes(),
                            );
                            short(SECTOR, first + 2 * nth)
                        })
                        .collect();
                    let entry = disc.file(pieces * SECTOR, &extents.concat());
                    disc.name(entry, NAMES_A_FILE);
                }
                with_an_empty_iso_9660_volume_beside_it(disc.stored())
            })
        })
        .into()
}

fn shapes_of_extents() -> Vec<Shape> {
    vec![
        Shape::new("files of many extents out of order", 200, |count| {
            let mut disc = Disc::new();
            let first = disc.blocks(2 * count);
            for nth in 0..2 * count {
                disc.put(first + nth, format!("{nth:08}").repeat(256).as_bytes());
            }
            let extents: Vec<_> = (0..count)
                .map(|nth| short(SECTOR, first + 2 * nth))
                .collect();
            for shorter in 0..4 {
                let list = disc.chained(&extents);
                let entry = disc.file(count * SECTOR - shorter, &list);
                disc.name(entry, NAMES_A_FILE);
            }
            disc.stored()
        }),
        Shape::new("a file of gigabytes no one wrote", 400, |count| {
            let mut disc = Disc::new();
            let content = disc.blocks(1);
            disc.put(content, &[b'x'; SECTOR]);
            let unwritten = (1 << 30) - SECTOR;
            let extents: Vec<_> = (0..2 * count)
                .map(|nth| match nth % 2 {
                    0 => short(SECTOR, content),
                    _ => short(unwritten | 2 << 30, 0),
                })
                .collect();
            let list = disc.chained(&extents);
            let entry = disc.put_an_entry(&Entry {
                kind: A_FILE,
                length: usize::try_from(u32::MAX).unwrap(),
                form: SHORT,
                holds: &list,
                streams: None,
            });
            disc.name(entry, NAMES_A_FILE);
            disc.stored()
        }),
        Shape::new(
            "files whose last extents end before their blocks",
            10,
            |count| {
                let mut disc = Disc::new();
                let first = disc.blocks(400);
                let extents: Vec<_> = (0..200)
                    .map(|nth| short(if nth == 199 { 100 } else { SECTOR }, first + 2 * nth))
                    .collect();
                for shorter in 0..count {
                    let entry = disc.file(200 * SECTOR - shorter, &extents.concat());
                    disc.name(entry, NAMES_A_FILE);
                }
                disc.put(first + 399, b"the last");
                disc.stored()
            },
        ),
        Shape::new("extents behind the last one of nothing", 100, |count| {
            let mut disc = Disc::new();
            let first = disc.blocks(count);
            for nth in 0..count {
                let list = [short(SECTOR, first + nth), vec![0; 1_800]].concat();
                let entry = disc.file(SECTOR + nth, &list);
                disc.name(entry, NAMES_A_FILE);
            }
            disc.stored()
        }),
    ]
}

fn shapes_of_volumes() -> Vec<Shape> {
    let many_plain_maps = || plain_map(0).repeat(MAPS_IN_A_DESCRIPTOR);
    vec![
        Shape::new("sequences that lead to each other", 200, |count| {
            let mut disc = Disc::new();
            disc.put_the_tree();
            let first = PARTITION + disc.blocks(count);
            for nth in 0..count {
                let sector = first + nth;
                let next = first + (nth + 7_919) % count;
                let mut body = [&low_32(2)[..], &short(SECTOR * count, next)].concat();
                body.resize(496, 0);
                disc.put_sector(sector, &tagged(SEQUENCE_GOES_ON, &body, sector));
            }
            disc.anchored(first, count)
        }),
        Shape::new("partitions of other numbers", 200, |count| {
            Disc::new().sequenced(numbered(count), vec![plain_map(0)])
        }),
        Shape::new(
            "volumes of maps that name the last partition",
            100,
            |count| {
                let maps = plain_map(count - 1).repeat(MAPS_IN_A_DESCRIPTOR);
                Disc::new().sequenced(numbered(count), vec![maps; count])
            },
        ),
        Shape::new("volumes of maps that name no partition", 100, |count| {
            let maps = plain_map(60_000).repeat(MAPS_IN_A_DESCRIPTOR);
            Disc::new().sequenced(numbered(count), vec![maps; count])
        }),
        Shape::new("volumes of other maps", 100, |count| {
            let volumes = (0..count)
                .map(|nth| {
                    let others = nth % MAPS_IN_A_DESCRIPTOR;
                    let first = plain_map(0).repeat(MAPS_IN_A_DESCRIPTOR - others);
                    [first, plain_map(1).repeat(others)].concat()
                })
                .collect();
            Disc::new().sequenced(numbered(2), volumes)
        }),
        Shape::new("places given one partition", 100, move |count| {
            Disc::new().sequenced(placed_apart(count), vec![many_plain_maps()])
        }),
        Shape::new(
            "places given the partition of four volumes",
            100,
            move |count| Disc::new().sequenced(placed_apart(count), vec![many_plain_maps(); 4]),
        ),
    ]
}

fn shapes_of_spared_and_metadata_partitions() -> Vec<Shape> {
    vec![
        Shape::new("volumes over long sparing tables", 4, |count| {
            let mut disc = Disc::new().files(1);
            let packets: Vec<_> = (0..7_000).map(|nth| (16 * (7_000 - nth), 5)).collect();
            let map = disc.sparing(&packets, 16);
            disc.sequenced(numbered(1), vec![map; count])
        }),
        Shape::new(
            "a file in packets of one block spared elsewhere",
            400,
            |count| {
                let mut disc = Disc::new();
                let first = disc.blocks(count);
                let spares = disc.blocks(count);
                let packets: Vec<_> = (0..count)
                    .map(|nth| (first + nth, PARTITION + spares + count - 1 - nth))
                    .collect();
                for (nth, (_, lies_at)) in packets.iter().enumerate() {
                    disc.put_sector(*lies_at, format!("{nth:08}").repeat(256).as_bytes());
                }
                for shorter in 0..8 {
                    let length = count * SECTOR - shorter;
                    let entry = disc.file(length, &short(length, first));
                    disc.name(entry, NAMES_A_FILE);
                }
                let map = disc.sparing(&packets, 1);
                disc.sequenced(numbered(1), vec![map])
            },
        ),
        Shape::new("volumes of metadata files that lie nowhere", 40, |count| {
            let absent = metadata_map(NOWHERE, NOWHERE + 1).repeat(12);
            let maps = [plain_map(0).repeat(130), absent].concat();
            Disc::new().sequenced(numbered(1), vec![maps; count])
        }),
        Shape::new(
            "volumes in large sectors of absent metadata files",
            20,
            |count| {
                let absent = metadata_map(NOWHERE, NOWHERE + 1).repeat(32);
                let maps = [plain_map(0).repeat(260), absent].concat();
                Disc::of_sectors(4_096).sequenced(numbered(1), vec![maps; count])
            },
        ),
        Shape::new(
            "volumes of metadata files and mirrors that differ",
            40,
            |count| {
                let mut disc = Disc::new().files(1);
                let files = [0, 1].map(|of_the_mirror| {
                    let extents: Vec<_> = (0..200)
                        .map(|nth| short(SECTOR, 2 * nth + of_the_mirror))
                        .collect();
                    disc.file(200 * SECTOR, &extents.concat())
                });
                let maps = [plain_map(0), metadata_map(files[0], files[1])].concat();
                disc.sequenced(numbered(1), vec![maps; count])
            },
        ),
    ]
}

fn shapes_of_virtual_tables() -> Vec<Shape> {
    vec![
        Shape::new("volumes of many virtual partitions", 20, |count| {
            let disc = Disc::through_a_virtual_table().files(1);
            disc.sequenced(numbered(1), vec![virtual_map().repeat(25); count])
        })
        .mostly_copied(),
        Shape::new("places given a virtual partition", 40, |count| {
            let disc = Disc::through_a_virtual_table().files(1);
            let maps = [plain_map(0), virtual_map()].concat();
            disc.sequenced(placed_apart(count), vec![maps])
        }),
        Shape::new("virtual tables that each follow another", 30, |count| {
            let mut disc = Disc::through_a_virtual_table().files(count);
            disc.put_the_tree();
            let places = disc.places.clone().unwrap();
            let mut before = NONE;
            for _ in 0..count {
                let table = virtual_table(before, &places);
                before = low_32(disc.put_a_virtual_table(&table));
            }
            disc.described()
        }),
        Shape::new(
            "a virtual table in as many extents as blocks",
            20,
            |count| {
                let mut disc = Disc::through_a_virtual_table().files(2 * count);
                disc.put_the_tree();
                let mut places = disc.places.clone().unwrap();
                places.resize(512 * count, 0);
                let table = virtual_table(NONE, &places);
                let blocks = table.len().div_ceil(SECTOR);
                let first = disc.blocks(blocks);
                let mut extents = Vec::new();
                for (nth, piece) in table.chunks(SECTOR).enumerate() {
                    let block = first + blocks - 1 - nth;
                    disc.put(block, piece);
                    extents.push(short(piece.len(), block));
                }
                let list = disc.chained(&extents);
                let entry = Entry {
                    kind: A_VIRTUAL_TABLE,
                    length: table.len(),
                    form: SHORT,
                    holds: &list,
                    streams: None,
                };
                let lies_at = disc.blocks(1);
                disc.put(lies_at, &entry.stored_at(lies_at, 0));
                disc.described()
            },
        ),
        Shape::new("virtual tables wherever one may lie", 10, |count| {
            let mut disc = Disc::through_a_virtual_table().files(1);
            disc.put_the_tree();
            let mut places = disc.places.clone().unwrap();
            places.resize(512 * count, 0);
            let table = virtual_table(NONE, &places);
            let first = disc.blocks(count + 1);
            disc.put(first, &table);
            for shorter in 0..156 {
                let length = table.len() - 4 * shorter;
                let entry = Entry {
                    kind: A_VIRTUAL_TABLE,
                    length,
                    form: SHORT,
                    holds: &short(length, first),
                    streams: None,
                };
                let lies_at = disc.blocks(1);
                disc.put(lies_at, &entry.stored_at(lies_at, 0));
            }
            disc.described()
        }),
    ]
}

fn told_of_space(mut disc: Vec<u8>, field: usize, tables: &[(usize, usize)]) -> Vec<u8> {
    for (nth, (length, block)) in tables.iter().enumerate() {
        let at = FIRST_SEQUENCE + nth;
        let mut body = partition_descriptor((nth, PARTITION), at)[16..512].to_vec();
        body[field - 16..field - 8].copy_from_slice(&short(*length, *block));
        let stored = tagged(5, &body, at);
        disc[at * SECTOR..at * SECTOR + stored.len()].copy_from_slice(&stored);
    }
    disc
}

fn a_bitmap(blocks: usize, bits: u8, block: usize) -> Vec<u8> {
    let bytes = blocks.div_ceil(8);
    let body = [&low_32(blocks)[..], &low_32(bytes), &vec![bits; bytes]].concat();
    let mut bitmap = tagged(264, &body[..8], block);
    bitmap.extend(&body[8..]);
    bitmap
}

fn with_free_blocks(count: usize, bits: u8, of_a_block: impl Fn(usize) -> Vec<u8>) -> Vec<u8> {
    let mut disc = Disc::new();
    let first = disc.blocks(count);
    for nth in 0..count {
        disc.put(first + nth, &of_a_block(nth));
    }
    let blocks = first + count;
    let length = 24 + blocks.div_ceil(8);
    let at = disc.blocks(length.div_ceil(SECTOR));
    disc.put(at, &a_bitmap(blocks, bits, at));
    told_of_space(disc.stored(), 64, &[(length, at)])
}

fn shapes_of_what_lies_beside_the_files() -> Vec<Shape> {
    let old = |nth: usize| format!("{nth:020}").into_bytes();
    vec![
        Shape::new(
            "free blocks that each hold something",
            1_000,
            move |count| with_free_blocks(count, 0x55, old),
        ),
        Shape::new("free blocks that hold nothing", 2_000, |count| {
            with_free_blocks(count, 0x55, |_| vec![0; SECTOR])
        }),
        Shape::new("blocks in one stretch that is free", 2_000, move |count| {
            with_free_blocks(count, 0xff, old)
        }),
        Shape::new("blocks a table frees over and over", 40, move |count| {
            let mut disc = Disc::new();
            let blocks = disc.blocks(count);
            for nth in 0..count {
                disc.put(blocks + nth, &old(nth));
            }
            let at = disc.blocks(1);
            let mut body = vec![0; 20];
            body.extend(low_32(8 * count));
            for nth in 0..count {
                body.extend(short(SECTOR * (count - nth), blocks));
            }
            disc.put(at, &tagged(263, &body, at));
            told_of_space(disc.stored(), 56, &[(SECTOR, at)])
        }),
        Shape::new("bitmaps of a partition each", 50, |count| {
            let mut disc = Disc::new();
            let bitmaps = disc.blocks(count);
            let tables: Vec<_> = (0..count).map(|nth| (1_024, bitmaps + nth)).collect();
            for (_, block) in &tables {
                disc.put(*block, &a_bitmap(8_000, 0x55, *block));
            }
            let image = disc.sequenced(numbered(count), vec![plain_map(0)]);
            told_of_space(image, 64, &tables)
        }),
    ]
}

fn shapes_of_what_the_volume_descriptors_lead_to() -> Vec<Shape> {
    let old = |nth: usize| format!("{nth:020}").into_bytes();
    vec![
        Shape::new("replaced packets that hold something", 100, move |count| {
            let mut disc = Disc::new().files(1);
            disc.next = disc.next.next_multiple_of(4);
            let replaced = disc.blocks(8 * count);
            for nth in 0..4 * count {
                disc.put(replaced + nth, &old(nth));
            }
            let packets: Vec<_> = (0..count)
                .map(|nth| (replaced + 4 * nth, PARTITION + replaced + 4 * (count + nth)))
                .collect();
            let map = disc.sparing(&packets, 4);
            disc.sequence.volumes = vec![map];
            disc.stored()
        }),
        Shape::new("anchors in a row", 400, |count| {
            let mut image = Disc::new().files(1).stored();
            for sector in ANCHOR + 1..=ANCHOR + 40 {
                image[sector * SECTOR..(sector + 1) * SECTOR].fill(0);
            }
            let first = image.len() / SECTOR;
            for nth in 0..count {
                let mut body = short(SECTOR, first + nth);
                body.resize(496, 0);
                let mut anchor = tagged(2, &body, first + nth);
                anchor.resize(SECTOR, 0);
                image.extend(anchor);
            }
            image
        }),
        Shape::new("integrity descriptors that lead on", 300, |count| {
            let mut disc = Disc::new();
            let first = PARTITION + disc.blocks(count);
            for nth in 0..count {
                let next = first + (nth + 7_919) % count;
                let mut body = [&[0; 12][..], &short(SECTOR, next)].concat();
                body.resize(496, 0);
                disc.put_sector(first + nth, &tagged(9, &body, first + nth));
            }
            let mut image = disc.stored();
            let at = FIRST_SEQUENCE + 1;
            let mut body = volume_descriptor(&plain_map(0), SECTOR, 0, at)[16..].to_vec();
            body[432 - 16..440 - 16].copy_from_slice(&short(SECTOR, first));
            let stored = tagged(6, &body, at);
            image[at * SECTOR..at * SECTOR + stored.len()].copy_from_slice(&stored);
            image
        }),
        Shape::new("entries of long attributes", 300, |count| {
            let mut disc = Disc::new().files(count);
            for block in FIRST_FREE..FIRST_FREE + count {
                let at = (PARTITION + block) * SECTOR;
                let mut body = disc.bytes[at + 16..at + 176 + 20].to_vec();
                let attributes: Vec<u8> = (0..1_600)
                    .map(|byte| u8::try_from(byte * block % 251).unwrap())
                    .collect();
                body.splice(160..160, attributes);
                body[168 - 16..172 - 16].copy_from_slice(&low_32(1_600));
                disc.put(block, &tagged(FILE_ENTRY, &body, block));
            }
            disc.stored()
        }),
        Shape::new(
            "sectors nothing leads to that hold nothing",
            2_000,
            |count| {
                let mut disc = Disc::new().files(1);
                let first = disc.blocks(count);
                disc.put(first + count - 1, &[0; SECTOR]);
                disc.stored()
            },
        ),
    ]
}

#[test]
fn reading_a_udf_image_costs_what_it_is_charged() {
    let shapes = [
        shapes_of_directories(),
        shapes_of_extents(),
        shapes_of_files_two_volumes_find(),
        shapes_of_volumes(),
        shapes_of_spared_and_metadata_partitions(),
        shapes_of_virtual_tables(),
        shapes_of_what_lies_beside_the_files(),
        shapes_of_what_the_volume_descriptors_lead_to(),
    ];
    work_cost::each_costs_what_it_is_charged(
        "udf-walk-cost",
        FILE_TYPES,
        &shapes.into_iter().flatten().collect::<Vec<_>>(),
    );
}
