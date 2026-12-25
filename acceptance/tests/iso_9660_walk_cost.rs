#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "builders/iso_9660_image.rs"]
#[allow(dead_code)]
mod iso_9660_image;
#[path = "builders/work_cost.rs"]
#[allow(dead_code)]
mod work_cost;

use iso_9660_image::{DIRECTORY, Fields, GOES_ON, SECTOR_BYTES, in_raw_sectors, stored_twice};
use work_cost::Shape;

const FILE_TYPES: &str = "\
1:*:014344303031{2043-2443}4344303031:ISO9660:CL_TYPE_ANY:CL_TYPE_ISO9660
";
const DESCRIPTORS: usize = 16;
const ROOT: usize = 64;
const CONTENTS: usize = 3_000;
const AREAS_CHAINED: usize = 32;
const ENTRIES_OF_A_CATALOG: usize = 63;

struct Disc(Vec<u8>);

impl Disc {
    fn new() -> Self {
        Self(Vec::new())
    }

    fn put_at(mut self, at: usize, bytes: &[u8]) -> Self {
        let end = (at + bytes.len()).next_multiple_of(SECTOR_BYTES);
        if self.0.len() < end {
            self.0.resize(end, 0);
        }
        self.0[at..at + bytes.len()].copy_from_slice(bytes);
        self
    }

    fn put(self, sector: usize, bytes: &[u8]) -> Self {
        self.put_at(sector * SECTOR_BYTES, bytes)
    }

    fn described_by(self, descriptors: &[Vec<u8>]) -> Self {
        let end = iso_9660_image::descriptor(0xff, b"", b"");
        self.put(DESCRIPTORS, &[descriptors.concat(), end].concat())
    }

    fn listing(records: &[Vec<u8>]) -> Self {
        let tree = tree_at(ROOT, records);
        let described = descriptor(1, ROOT, tree.len());
        Self::new().put(ROOT, &tree).described_by(&[described])
    }

    fn up_to_sector(mut self, sectors: usize) -> Self {
        self.0.resize((sectors * SECTOR_BYTES).max(self.0.len()), 0);
        self
    }
}

fn number(value: usize) -> u32 {
    u32::try_from(value).unwrap()
}

fn record(name: &[u8], sector: usize, length: usize, fields: Fields) -> Vec<u8> {
    iso_9660_image::record(name, number(sector), number(length), fields)
}

fn file(nth: usize, sector: usize, length: usize) -> Vec<u8> {
    record(&name(nth), sector, length, Fields::default())
}

fn name(nth: usize) -> Vec<u8> {
    format!("{nth:06}").into_bytes()
}

fn a_directory() -> Fields {
    Fields {
        flags: DIRECTORY,
        ..Fields::default()
    }
}

fn interleaved() -> Fields {
    Fields {
        file_unit: 1,
        gap: 1,
        ..Fields::default()
    }
}

fn only_debar_opens() -> Fields {
    Fields {
        file_unit: 1,
        ..a_directory()
    }
}

fn dots(sector: usize, length: usize) -> Vec<u8> {
    [
        record(&[0], sector, length, a_directory()),
        record(&[1], sector, SECTOR_BYTES, a_directory()),
    ]
    .concat()
}

fn in_sectors(records: &[Vec<u8>]) -> Vec<u8> {
    let mut listed = Vec::new();
    for record in records {
        if listed.len() % SECTOR_BYTES + record.len() > SECTOR_BYTES {
            listed.resize(listed.len().next_multiple_of(SECTOR_BYTES), 0);
        }
        listed.extend(record);
    }
    listed.resize(listed.len().next_multiple_of(SECTOR_BYTES), 0);
    listed
}

fn tree_at(sector: usize, records: &[Vec<u8>]) -> Vec<u8> {
    let with_dots = |length| [&[dots(sector, length)], records].concat();
    let length = in_sectors(&with_dots(0)).len();
    in_sectors(&with_dots(length))
}

fn descriptor(kind: u8, root: usize, length: usize) -> Vec<u8> {
    iso_9660_image::descriptor(kind, b"", &record(&[0], root, length, a_directory()))
}

fn with_path_tables(mut descriptor: Vec<u8>, sector: usize, length: usize) -> Vec<u8> {
    descriptor[132..140].copy_from_slice(&stored_twice(number(length)));
    descriptor[140..144].copy_from_slice(&number(sector).to_le_bytes());
    descriptor[148..152].copy_from_slice(&number(sector).to_be_bytes());
    descriptor
}

fn with_fields(mut record: Vec<u8>, fields: &[u8]) -> Vec<u8> {
    record.extend(fields);
    record.resize(record.len().next_multiple_of(2), 0);
    record[0] = u8::try_from(record.len()).unwrap();
    record
}

fn going_on_at(sector: usize, within: usize, length: usize) -> Vec<u8> {
    [
        b"CE\x1c\x01".to_vec(),
        stored_twice(number(sector)),
        stored_twice(number(within)),
        stored_twice(number(length)),
    ]
    .concat()
}

fn moved_to(sector: usize) -> Vec<u8> {
    [b"CL\x0c\x01".to_vec(), stored_twice(number(sector))].concat()
}

fn packed_as(block_log: u8, length: usize) -> Vec<u8> {
    [
        b"ZF\x10\x01pz\x04".to_vec(),
        vec![block_log],
        stored_twice(number(length)),
    ]
    .concat()
}

fn both_ways(low: usize, high: usize) -> [u8; 8] {
    let mut stated = [0; 8];
    stated[..4].copy_from_slice(&number(low).to_le_bytes());
    stated[4..].copy_from_slice(&number(high).to_be_bytes());
    stated
}

fn contradicting(mut record: Vec<u8>, extent: [u8; 8], length: [u8; 8]) -> Vec<u8> {
    record[2..10].copy_from_slice(&extent);
    record[10..18].copy_from_slice(&length);
    record
}

fn boot_record(catalog: usize) -> Vec<u8> {
    let mut record = iso_9660_image::descriptor(0, b"", b"");
    record[7..30].copy_from_slice(b"EL TORITO SPECIFICATION");
    record[71..75].copy_from_slice(&number(catalog).to_le_bytes());
    record
}

fn catalog(entries: impl Fn(usize) -> (usize, u16, u8)) -> Vec<u8> {
    let mut catalog = vec![0; 32];
    catalog[0] = 1;
    catalog[28..32].copy_from_slice(&[0xaa, 0x55, 0x55, 0xaa]);
    for nth in 0..ENTRIES_OF_A_CATALOG {
        let (sector, sectors, emulated) = entries(nth);
        let mut entry = [0; 32];
        entry[0] = 0x88;
        entry[1] = emulated;
        entry[6..8].copy_from_slice(&sectors.to_le_bytes());
        entry[8..12].copy_from_slice(&number(sector).to_le_bytes());
        catalog.extend(entry);
    }
    catalog
}

fn packed(length: usize, block_log: u8, places: &[usize]) -> Vec<u8> {
    let mut packed = vec![0x37, 0xe4, 0x53, 0x96, 0xc9, 0xdb, 0xd6, 7];
    packed.extend(number(length).to_le_bytes());
    packed.extend([4, block_log, 0, 0]);
    for place in places {
        packed.extend(number(*place).to_le_bytes());
    }
    packed
}

fn packed_in_a_broken_block() -> Vec<u8> {
    [
        packed(60_000, 15, &[24, 40]),
        vec![0x78, 0x9c],
        vec![0xff; 22],
    ]
    .concat()
}

fn interleaved_files(count: usize) -> Disc {
    let overlapping: Vec<Vec<u8>> = (0..count)
        .map(|nth| {
            record(
                &name(nth),
                CONTENTS,
                count * SECTOR_BYTES - nth,
                interleaved(),
            )
        })
        .collect();
    Disc::listing(&overlapping).up_to_sector(CONTENTS + 2 * count)
}

fn chained_areas(count: usize, field: &[u8]) -> Disc {
    let mut area = going_on_at(0, 0, SECTOR_BYTES);
    while area.len() + field.len() <= SECTOR_BYTES {
        area.extend(field);
    }
    let leading: Vec<Vec<u8>> = (0..count)
        .map(|nth| {
            with_fields(
                file(nth, ROOT + 1 + nth % 9, 16),
                &going_on_at(CONTENTS, 0, SECTOR_BYTES),
            )
        })
        .collect();
    (0..AREAS_CHAINED).fold(Disc::listing(&leading), |disc, nth| {
        let next = going_on_at(CONTENTS + nth + 1, 0, SECTOR_BYTES);
        let area = [&next[..], &area[next.len()..]].concat();
        disc.put(CONTENTS + nth, &area)
    })
}

fn each_leading_to_a_field_of(length: usize, apart: usize, count: usize) -> Vec<u8> {
    let in_a_sector = SECTOR_BYTES / apart;
    let sectors = |stretches: usize| stretches.div_ceil(in_a_sector);
    let leading: Vec<Vec<u8>> = (0..count)
        .map(|nth| {
            let elsewhere = going_on_at(
                CONTENTS + nth / in_a_sector,
                nth % in_a_sector * apart,
                length,
            );
            with_fields(file(nth, ROOT + 1 + nth % 9, 16), &elsewhere)
        })
        .collect();
    let mut field = a_field_of(length);
    field.resize(apart, 0);
    (0..sectors(count))
        .fold(Disc::listing(&leading), |disc, nth| {
            disc.put(CONTENTS + nth, &field.repeat(in_a_sector))
        })
        .0
}

fn a_field_of(length: usize) -> Vec<u8> {
    let mut field = b"ZZ\x00\x01".to_vec();
    field[2] = u8::try_from(length).unwrap();
    field.resize(length, b'k');
    field
}

fn areas_across_raw_sectors(count: usize) -> Vec<u8> {
    let half = SECTOR_BYTES / 2;
    let leading: Vec<Vec<u8>> = (0..count)
        .map(|nth| {
            with_fields(
                file(nth, ROOT + 1 + nth % 9, 16),
                &going_on_at(CONTENTS, half, SECTOR_BYTES),
            )
        })
        .collect();
    let disc = (0..=AREAS_CHAINED).fold(Disc::listing(&leading), |disc, nth| {
        let next = going_on_at(CONTENTS + nth + 1, half, SECTOR_BYTES);
        disc.put_at(
            (CONTENTS + nth) * SECTOR_BYTES + half,
            &[next, b"CE\x04\x01".repeat(200)].concat(),
        )
    });
    in_raw_sectors(&disc.0, 2352, 16)
}

fn hidden_records(count: usize, fields: &[u8]) -> Disc {
    let hiding: Vec<Vec<u8>> = (0..count)
        .map(|nth| {
            let hidden = (0..3).flat_map(|behind| {
                with_fields(
                    record(
                        format!("{behind}").as_bytes(),
                        ROOT + 1 + (nth + behind) % 97,
                        16 + nth % 5,
                        Fields::default(),
                    ),
                    fields,
                )
            });
            with_fields(file(nth, ROOT + 1, 16), &hidden.collect::<Vec<u8>>())
        })
        .collect();
    let areas = [moved_to(ROOT), b"ZZ\x04\x01".repeat(400)].concat();
    (0..AREAS_CHAINED).fold(Disc::listing(&hiding), |disc, nth| {
        let next = going_on_at(CONTENTS + nth + 1, 0, SECTOR_BYTES);
        disc.put(CONTENTS + nth, &[&next[..], &areas].concat())
    })
}

fn sessions(count: usize) -> Disc {
    let listed: Vec<Vec<u8>> = (0..200)
        .map(|nth| file(nth, 200 + nth % 7, 100 + nth))
        .collect();
    let first = Disc::listing(&listed);
    let root = first.0[DESCRIPTORS * SECTOR_BYTES..(DESCRIPTORS + 2) * SECTOR_BYTES].to_vec();
    (0..count).fold(first.up_to_sector(210), |disc, nth| {
        disc.put(220 + 3 * nth, &root)
    })
}

fn searched(count: usize, sector: &[u8]) -> Disc {
    let after = ROOT + 6;
    let listed = [record(
        b"D",
        after,
        count * SECTOR_BYTES,
        only_debar_opens(),
    )];
    Disc::listing(&listed).put(after, &sector.repeat(count))
}

fn blocks_of_a_byte(count: usize) -> Vec<u8> {
    let root = 0x9000;
    let length = count * 512;
    let mut records = vec![record(&[0], root, length, a_directory())];
    records.extend((0..count * 10).map(|nth| file(nth, root + nth * 7, 100 + nth % 977)));
    let mut listed = in_sectors(&records);
    listed.truncate(length);
    let mut described = descriptor(1, root, length);
    described[128..132].copy_from_slice(&[1, 0, 0, 1]);
    Disc::new()
        .put_at(root, &listed)
        .described_by(&[described])
        .up_to_sector(root / SECTOR_BYTES + count.div_ceil(4) + 4)
        .0
}

fn overlapping_directories(count: usize) -> Vec<u8> {
    let first = ROOT * 4;
    let length = count * 512;
    let mut described = descriptor(1, first, length);
    described[128..132].copy_from_slice(&[0, 2, 2, 0]);
    (0..count)
        .fold(Disc::new().described_by(&[described]), |disc, nth| {
            let left = length - nth * 512;
            let itself = record(&[0], first + nth, left, a_directory());
            let next = record(b"D", first + nth + 1, left - 512, a_directory());
            disc.put_at((first + nth) * 512, &[itself, next].concat())
        })
        .up_to_sector(ROOT + count.div_ceil(4) + 2)
        .0
}

fn directories_under_many_places(count: usize) -> Vec<u8> {
    let (first, last, root) = (80, 100, 300);
    let of_another_kind = iso_9660_image::descriptor(0xff, b"", b"");
    let leads_on = record(b"D", 500, SECTOR_BYTES, a_directory());
    let tree = [dots(root, SECTOR_BYTES), leads_on].concat();
    let marked = (DESCRIPTORS..=last).fold(Disc::new(), |disc, sector| {
        let is_a_volume = sector >= first && sector < last && sector % 2 == 0;
        disc.put(
            sector,
            &if is_a_volume {
                descriptor(1, root, SECTOR_BYTES)
            } else {
                of_another_kind.clone()
            },
        )
    });
    let placed = (0..=last).fold(marked, |disc, starts_at| disc.put(root + starts_at, &tree));
    (0..count)
        .fold(placed, |disc, nth| {
            let next = record(&[1], 501 + nth, SECTOR_BYTES, a_directory());
            disc.put(
                500 + nth,
                &[
                    record(&[0], 500 + nth, SECTOR_BYTES, a_directory()),
                    next,
                    file(nth, 2_000, 30),
                ]
                .concat(),
            )
        })
        .up_to_sector(3_200)
        .0
}

fn tags_of_checksums(count: usize) -> Vec<u8> {
    let after = |session: usize| DESCRIPTORS + 40 * session;
    (0..count)
        .fold(Disc::new(), |disc, session| {
            let at = after(session);
            let root = at + 4;
            let tag = |here: usize, next: usize| {
                format!("libisofs_checksum_tag_v1 pos={here} range_start=0 next={next} md5=0")
                    .into_bytes()
            };
            disc.put(at, &descriptor(1, root, SECTOR_BYTES))
                .put(at + 1, &iso_9660_image::descriptor(0xff, b"", b""))
                .put(at + 2, &tag(at + 2, at + 5))
                .put(root, &dots(root, SECTOR_BYTES))
                .put(at + 5, &tag(at + 5, at + 20))
                .put(at + 20, &tag(at + 20, 0))
        })
        .up_to_sector(after(count))
        .0
}

fn hard_disk_catalogs(count: usize) -> Vec<u8> {
    let root = DESCRIPTORS + 4 + 2 * count;
    let mut described = vec![descriptor(1, root, SECTOR_BYTES)];
    described.extend((0..count).map(|nth| boot_record(root + 1 + nth)));
    (0..count)
        .fold(
            Disc::new()
                .described_by(&described)
                .put(root, &dots(root, SECTOR_BYTES)),
            |disc, nth| {
                disc.put(
                    root + 1 + nth,
                    &catalog(|entry| {
                        (
                            1 + (nth * ENTRIES_OF_A_CATALOG + entry) % (3 * count),
                            u16::try_from(1 + entry).unwrap(),
                            4,
                        )
                    }),
                )
            },
        )
        .0
}

fn catalogs_of_one_disk(count: usize) -> Vec<u8> {
    let mut disk = vec![0; SECTOR_BYTES];
    disk[510..512].copy_from_slice(&[0x55, 0xaa]);
    for partition in [446, 462, 478, 494] {
        disk[partition + 8..partition + 12].copy_from_slice(&1u32.to_le_bytes());
        disk[partition + 12..partition + 16].copy_from_slice(&2u32.to_le_bytes());
    }
    let mut described = vec![descriptor(1, ROOT, SECTOR_BYTES)];
    described.extend(vec![boot_record(ROOT + 1); count]);
    Disc::new()
        .described_by(&described)
        .put(ROOT, &dots(ROOT, SECTOR_BYTES))
        .put(ROOT + 1, &catalog(|_| (ROOT + 2, 1, 4)))
        .put(ROOT + 2, &disk)
        .0
}

fn files_and_extents() -> Vec<Shape> {
    vec![
        Shape::new("interleaved files over one another", 40, |count| {
            interleaved_files(count).0
        }),
        Shape::new("interleaved files of raw sectors", 40, |count| {
            in_raw_sectors(&interleaved_files(count).0, 2352, 16)
        }),
        Shape::new("small files over one another", 1_000, |count| {
            let listed: Vec<Vec<u8>> = (0..count)
                .map(|nth| file(nth, ROOT + nth % 50, 1 + nth / 50))
                .collect();
            Disc::listing(&listed).up_to_sector(ROOT + 60).0
        }),
        Shape::new("records that contradict themselves", 300, |count| {
            let listed: Vec<Vec<u8>> = (0..count)
                .map(|nth| {
                    let fields = Fields {
                        attribute_blocks: 1,
                        ..Fields::default()
                    };
                    let at = CONTENTS + nth;
                    contradicting(
                        record(&name(nth), at, 100, fields),
                        both_ways(at, at + 1),
                        both_ways(5_000, 3_000),
                    )
                })
                .collect();
            Disc::listing(&listed).up_to_sector(CONTENTS + 10 + count).0
        }),
        Shape::new("extents of one file", 1_000, |count| {
            let listed: Vec<Vec<u8>> = (0..count)
                .map(|nth| {
                    let fields = Fields {
                        flags: if nth + 1 == count { 0 } else { GOES_ON },
                        ..Fields::default()
                    };
                    record(b"A", CONTENTS + nth % 7, 3_000 + nth % 5, fields)
                })
                .collect();
            Disc::listing(&listed).up_to_sector(CONTENTS + 10).0
        }),
        Shape::new("files of fifty extents", 1_000, |count| {
            let listed: Vec<Vec<u8>> = (0..count)
                .map(|nth| {
                    let fields = Fields {
                        flags: if nth % 50 == 49 { 0 } else { GOES_ON },
                        ..Fields::default()
                    };
                    record(b"A", CONTENTS + nth % 7, SECTOR_BYTES, fields)
                })
                .collect();
            Disc::listing(&listed).up_to_sector(CONTENTS + 10).0
        }),
        Shape::new("extents of growing lengths over one block", 20, |count| {
            let listed: Vec<Vec<u8>> = (0..count)
                .map(|nth| {
                    let fields = Fields {
                        flags: if nth + 1 == count { 0 } else { GOES_ON },
                        ..Fields::default()
                    };
                    record(b"A", ROOT - 20, 100_000 + nth, fields)
                })
                .collect();
            Disc::listing(&listed).up_to_sector(ROOT + 60).0
        }),
        Shape::new("blocks of one byte", 15, blocks_of_a_byte),
    ]
}

fn packed_files() -> Vec<Shape> {
    vec![
        Shape::new("one broken packed file listed often", 400, |count| {
            let listed: Vec<Vec<u8>> = (0..count)
                .map(|nth| file(nth, CONTENTS, 48 + nth))
                .collect();
            Disc::listing(&listed)
                .put(CONTENTS, &packed_in_a_broken_block())
                .up_to_sector(CONTENTS + 2)
                .0
        }),
        Shape::new("broken packed files", 400, |count| {
            let listed: Vec<Vec<u8>> = (0..count)
                .map(|nth| file(nth, CONTENTS + nth, 48))
                .collect();
            let mut each = packed_in_a_broken_block();
            each.resize(SECTOR_BYTES, 0);
            Disc::listing(&listed).put(CONTENTS, &each.repeat(count)).0
        }),
        Shape::new("packed blocks of zeros", 200, |count| {
            let zeros = packed(count << 17, 17, &vec![16; count + 1]);
            let sector = ROOT + 6;
            Disc::listing(&[file(0, sector, zeros.len())])
                .put(sector, &zeros)
                .0
        }),
        Shape::new("files only a record states to be packed", 12, |count| {
            let listed: Vec<Vec<u8>> = (0..count)
                .map(|nth| {
                    let fields = Fields {
                        file_unit: 1,
                        ..Fields::default()
                    };
                    with_fields(
                        record(&name(nth), CONTENTS + nth % 50, SECTOR_BYTES, fields),
                        &packed_as(15, 100_000),
                    )
                })
                .collect();
            let mut each = [vec![1; 16], vec![0; 32]].concat();
            each.resize(SECTOR_BYTES, 1);
            Disc::listing(&listed).put(CONTENTS, &each.repeat(50)).0
        }),
        Shape::new(
            "records that state a packed gibibyte of zeros",
            2,
            |count| {
                let listed: Vec<Vec<u8>> = (0..count)
                    .map(|nth| {
                        with_fields(
                            file(nth, CONTENTS, SECTOR_BYTES - nth % 100),
                            &packed_as(30, (1 << 30) - nth),
                        )
                    })
                    .collect();
                Disc::listing(&listed)
                    .put(
                        CONTENTS,
                        &[vec![0; 16], vec![1; SECTOR_BYTES - 16]].concat(),
                    )
                    .up_to_sector(CONTENTS + 2)
                    .0
            },
        )
        .mostly_copied(),
    ]
}

fn directories() -> Vec<Shape> {
    vec![
        Shape::new("long directories over many short ones", 40, |count| {
            let mut listed: Vec<Vec<u8>> = (0..count)
                .map(|nth| record(&name(nth), CONTENTS + 2 * nth, SECTOR_BYTES, a_directory()))
                .collect();
            listed.extend((0..count / 2).map(|nth| {
                record(
                    &name(nth),
                    CONTENTS,
                    (4 * count - nth) * SECTOR_BYTES,
                    a_directory(),
                )
            }));
            Disc::listing(&listed).up_to_sector(CONTENTS + 4 * count).0
        }),
        Shape::new("directories over one another", 60, overlapping_directories),
        Shape::new("directories searched for records", 20, |count| {
            let sector = [vec![0; 100], vec![5], vec![b'!'; SECTOR_BYTES - 101]].concat();
            searched(count, &sector).0
        }),
        Shape::new("directories searched among near records", 20, |count| {
            let near = record(b"A", 5_000, 1, Fields::default());
            let mut sector = vec![0xff];
            sector.extend(near[1..].repeat(60));
            sector.resize(SECTOR_BYTES, 0xff);
            searched(count, &sector).0
        }),
        Shape::new("directories that say they lie elsewhere", 600, |count| {
            let first = ROOT + 40;
            (0..count)
                .fold(
                    Disc::listing(&[record(b"D", first, SECTOR_BYTES, a_directory())]),
                    |disc, nth| {
                        let at = first + nth;
                        disc.put(at, &dots(at + 1, SECTOR_BYTES))
                    },
                )
                .up_to_sector(first + count + 2)
                .0
        }),
        Shape::new(
            "directories whose every field contradicts itself",
            200,
            |count| {
                let listed: Vec<Vec<u8>> = (0..count)
                    .map(|nth| {
                        let fields = Fields {
                            attribute_blocks: 3,
                            ..a_directory()
                        };
                        contradicting(
                            record(&name(nth), 1, 1, fields),
                            both_ways(100 + nth % 5_000, 99 + nth % 4_999),
                            both_ways(2_048 + nth % 77, 4_096 + nth % 79),
                        )
                    })
                    .collect();
                Disc::listing(&listed).up_to_sector(5_300).0
            },
        ),
        Shape::new("entries of a path table", 10, |count| {
            let entry = [
                vec![1, 0],
                number(ROOT).to_le_bytes().to_vec(),
                vec![1, 0, 0, 0],
            ];
            let table = entry.concat().repeat(count * 200);
            Disc::new()
                .put(ROOT, &dots(ROOT, SECTOR_BYTES))
                .put(ROOT + 6, &table)
                .described_by(&[with_path_tables(
                    descriptor(1, ROOT, SECTOR_BYTES),
                    ROOT + 6,
                    table.len(),
                )])
                .0
        }),
    ]
}

fn areas_of_fields() -> Vec<Shape> {
    vec![
        Shape::new("chained areas of short fields", 40, |count| {
            chained_areas(count, b"ZZ\x04\x01").0
        }),
        Shape::new("chained areas of short file modes", 40, |count| {
            chained_areas(count, b"PX\x04\x01").0
        }),
        Shape::new("chained areas of short packings", 40, |count| {
            chained_areas(count, b"ZF\x08\x01pz\x04\x0f").0
        }),
        Shape::new("chained areas of short names", 40, |count| {
            chained_areas(count, b"NM\x05\x01\0").0
        }),
        Shape::new("chained areas of short links", 40, |count| {
            chained_areas(count, b"SL\x05\x01\0").0
        }),
        Shape::new(
            "chained areas of moved directories beside unknown fields",
            40,
            |count| chained_areas(count, b"CL\x04\x01ZZ\x03").0,
        ),
        Shape::new(
            "chained areas of names beside unknown fields",
            40,
            |count| chained_areas(count, b"NM\x04\x01ZZ\x03").0,
        ),
        Shape::new(
            "chained areas of times beside unknown fields",
            40,
            |count| chained_areas(count, b"TF\x05\x01\0ZZ\x03").0,
        ),
        Shape::new(
            "chained areas of file modes beside unknown fields",
            40,
            |count| chained_areas(count, b"PX\x0c\x01\x01\0\0\0\0\0\0\x01ZZ\x03").0,
        ),
        Shape::new("chained areas of long fields", 40, |count| {
            chained_areas(count, &a_field_of(100)).0
        }),
        Shape::new("chained areas of the longest blank fields", 40, |count| {
            chained_areas(count, &[&b"ZZ\xff\x01"[..], &[0; 251]].concat()).0
        }),
    ]
}

fn fields_of_records() -> Vec<Shape> {
    let each_with = |fields: Vec<u8>| {
        move |count: usize| {
            let listed: Vec<Vec<u8>> = (0..count)
                .map(|nth| with_fields(file(nth, ROOT + 1 + nth % 9, 16), &fields))
                .collect();
            Disc::listing(&listed).0
        }
    };
    vec![
        Shape::new(
            "the shortest fields",
            300,
            each_with(b"ZZ\x04\x01".repeat(52)),
        ),
        Shape::new(
            "fields that go on nowhere",
            300,
            each_with(b"CE\x04\x01".repeat(52)),
        ),
        Shape::new(
            "records moved to one directory",
            300,
            each_with(moved_to(ROOT)),
        ),
        Shape::new(
            "records that each hold a long field",
            300,
            each_with(a_field_of(180)),
        ),
        Shape::new(
            "records that each hold short fields between known ones",
            300,
            each_with(
                [b"PX\x0c\x01\x01\0\0\0\0\0\0\x01".to_vec(), a_field_of(24)]
                    .concat()
                    .repeat(5),
            ),
        ),
        Shape::new("records that share out one stretch", 1_000, |count| {
            each_leading_to_a_field_of(60, 60, count)
        }),
        Shape::new(
            "records that share out stretches between zeros",
            1_000,
            |count| each_leading_to_a_field_of(60, 60 + 68, count),
        ),
        Shape::new(
            "records that share out stretches too far apart",
            1_000,
            |count| each_leading_to_a_field_of(60, 256, count),
        ),
        Shape::new("files with old bytes behind their ends", 300, |count| {
            let listed: Vec<Vec<u8>> = (0..count)
                .map(|nth| file(nth, CONTENTS + nth, 16))
                .collect();
            let old = b"what an earlier file left here, ".repeat(SECTOR_BYTES / 32);
            (0..count)
                .fold(Disc::listing(&listed), |disc, nth| {
                    disc.put(CONTENTS + nth, &old)
                })
                .0
        }),
        Shape::new("areas across raw sectors", 40, areas_across_raw_sectors),
        Shape::new("records behind the names of others", 200, |count| {
            hidden_records(count, b"").0
        }),
        Shape::new("records behind the names of others lead on", 20, |count| {
            hidden_records(count, &going_on_at(CONTENTS, 0, SECTOR_BYTES)).0
        }),
    ]
}

fn descriptors() -> Vec<Shape> {
    let marks_in_a_row = |count: usize| {
        let root = 30 + count;
        Disc::new()
            .described_by(&vec![descriptor(1, root, SECTOR_BYTES); count])
            .put(root, &dots(root, SECTOR_BYTES))
            .0
    };
    vec![
        Shape::new("marks in a row", 20, marks_in_a_row),
        Shape::new("marks that lead to no root", 40, |count| {
            let mut follows = b"\x02CD001\x01".to_vec();
            follows.resize(SECTOR_BYTES, 1);
            let each = [descriptor(1, 5, SECTOR_BYTES), follows].concat();
            Disc::new()
                .put(DESCRIPTORS, &each.repeat(count))
                .up_to_sector(DESCRIPTORS + 2 * count + 2)
                .0
        }),
        Shape::new("sessions that lead to one root", 15, |count| {
            sessions(count).0
        }),
        Shape::new("descriptors of one root", 40, |count| {
            let root = 20 + count;
            let other = with_path_tables(descriptor(2, root, SECTOR_BYTES), DESCRIPTORS, 2_048);
            let mut described = vec![descriptor(1, root, SECTOR_BYTES)];
            described.extend(vec![other; count]);
            Disc::new()
                .described_by(&described)
                .put(root, &dots(root, SECTOR_BYTES))
                .0
        }),
        Shape::new("boot records of one catalog", 30, |count| {
            let root = 30 + count;
            let mut described = vec![descriptor(1, root, SECTOR_BYTES)];
            described.extend(vec![boot_record(root + 1); count]);
            Disc::new()
                .described_by(&described)
                .put(root, &dots(root, SECTOR_BYTES))
                .put(root + 1, &catalog(|entry| (root + 2 + entry, 4, 0)))
                .up_to_sector(root + 80)
                .0
        }),
        Shape::new(
            "marks that each may place one tree in many",
            320,
            directories_under_many_places,
        ),
        Shape::new("sectors that hold nothing", 2_000, |count| {
            Disc::listing(&[]).up_to_sector(CONTENTS + count).0
        }),
        Shape::new("tags of checksums", 40, tags_of_checksums),
        Shape::new("catalogs of hard disks", 4, hard_disk_catalogs),
        Shape::new("catalogs of one hard disk", 10, catalogs_of_one_disk),
    ]
}

#[test]
fn reading_an_iso_9660_image_costs_what_it_is_charged() {
    let shapes = [
        files_and_extents(),
        packed_files(),
        directories(),
        fields_of_records(),
        areas_of_fields(),
        descriptors(),
    ];

    work_cost::each_costs_what_it_is_charged(
        "iso-9660-walk-cost",
        FILE_TYPES,
        &shapes.into_iter().flatten().collect::<Vec<Shape>>(),
    );
}
