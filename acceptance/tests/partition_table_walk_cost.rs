#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "builders/work_cost.rs"]
#[allow(dead_code)]
mod work_cost;

use acceptance::partition_tables::{
    PROTECTIVE, SECTOR, Slot, boot_record, checksum_guid_header, crc32, slot, write_at,
};
use work_cost::Shape;

const FILE_TYPES: &str = "\
0:510:55aa:MBR:CL_TYPE_ANY:CL_TYPE_MBR
0:512:4546492050415254:GPT:CL_TYPE_ANY:CL_TYPE_GPT
0:512:504d0000:APM:CL_TYPE_ANY:CL_TYPE_APM
1:510:55aa:MBR:CL_TYPE_ANY:CL_TYPE_MBR
";
const DATA: u8 = 0x83;
const EXTENDED: u8 = 0x05;
const EXTENDED_BY_BLOCKS: u8 = 0x0f;
const ENTRY_BYTES: usize = 128;
const SECTOR_SIZES: [usize; 5] = [512, 1024, 2048, 4096, 8192];

fn number(value: usize) -> u32 {
    u32::try_from(value).unwrap()
}

fn wide(value: usize) -> [u8; 8] {
    u64::try_from(value).unwrap().to_le_bytes()
}

fn varied(sectors: usize) -> Vec<u8> {
    (0..sectors * SECTOR)
        .map(|at| u8::try_from((at / SECTOR + at * 7) % 251).unwrap())
        .collect()
}

fn put(disk: &mut [u8], sector: usize, bytes: &[u8]) {
    write_at(disk, sector * SECTOR, bytes);
}

fn chain(links: usize, stride: usize, holds: u8, turns_back: bool, lists: usize) -> Vec<u8> {
    let sectors = 2 + links * stride;
    let mut disk = varied(sectors);
    put(
        &mut disk,
        0,
        &boot_record(b"", &[slot(holds, 1, number(sectors - 1))]),
    );
    for link in 0..links {
        let is_the_last = link + 1 == links;
        let next = if is_the_last {
            links / 2 * stride
        } else {
            (link + 1) * stride
        };
        let mut slots: Vec<Slot> = (0..lists)
            .map(|nth| slot(DATA, number(1 + nth % stride), 1))
            .collect();
        if !is_the_last || turns_back {
            slots.push(slot(holds, number(next), number(stride)));
        }
        put(&mut disk, 1 + link * stride, &boot_record(b"", &slots));
    }
    disk
}

struct GuidTable {
    entry_bytes: usize,
    ranges: Vec<(usize, usize)>,
}

impl GuidTable {
    fn of(ranges: Vec<(usize, usize)>) -> Self {
        Self {
            entry_bytes: ENTRY_BYTES,
            ranges,
        }
    }

    fn written(&self) -> Vec<u8> {
        let mut table = vec![0u8; self.ranges.len() * self.entry_bytes];
        for (entry, (first, last)) in table.chunks_mut(self.entry_bytes).zip(&self.ranges) {
            write_at(entry, 0, &[0xa2; 32]);
            write_at(entry, 32, &wide(*first));
            write_at(entry, 40, &wide(*last));
        }
        table
    }

    fn sectors(&self) -> usize {
        (self.ranges.len() * self.entry_bytes).div_ceil(SECTOR)
    }

    fn header(&self, disk_bytes: usize, sector_size: usize, own: usize, table: usize) -> Vec<u8> {
        let last = disk_bytes / sector_size - 1;
        let mut header = vec![0u8; 92];
        write_at(&mut header, 0, b"EFI PART\0\0\x01\0\x5c");
        write_at(&mut header, 24, &wide(own));
        write_at(&mut header, 32, &wide(if own == 1 { last } else { 1 }));
        write_at(&mut header, 40, &wide(table + self.sectors()));
        write_at(&mut header, 48, &wide(last - 1));
        write_at(&mut header, 72, &wide(table));
        write_at(&mut header, 80, &number(self.ranges.len()).to_le_bytes());
        write_at(&mut header, 84, &number(self.entry_bytes).to_le_bytes());
        write_at(&mut header, 88, &crc32(&self.written()).to_le_bytes());
        checksum_guid_header(&mut header);
        header
    }

    fn on_a_disk(&self, content: usize) -> Vec<u8> {
        let sectors = 2 + self.sectors() + content + 1;
        let mut disk = varied(sectors);
        let protective = slot(PROTECTIVE, 1, number(sectors - 1));
        put(&mut disk, 0, &boot_record(b"", &[protective]));
        put(&mut disk, 1, &self.header(sectors * SECTOR, SECTOR, 1, 2));
        put(&mut disk, 2, &self.written());
        disk
    }
}

fn first_usable(entries: usize, entry_bytes: usize) -> usize {
    2 + (entries * entry_bytes).div_ceil(SECTOR)
}

fn one_table_named_by_ten_headers(entries: usize) -> Vec<u8> {
    let table_at = 64;
    let content = 1_024;
    let sectors = (table_at + entries.div_ceil(4) + content).next_multiple_of(16) + 64;
    let table = GuidTable::of(vec![(sectors / 16, sectors / 16); entries]);
    let mut disk = varied(sectors);
    for sector_size in SECTOR_SIZES {
        let in_sectors = table_at * SECTOR / sector_size;
        let last = disk.len() / sector_size - 1;
        for own in [1, last] {
            let header = table.header(disk.len(), sector_size, own, in_sectors);
            write_at(&mut disk, own * sector_size, &header);
        }
    }
    put(&mut disk, table_at, &table.written());
    disk
}

fn apple_map(entries: usize, step: usize, block_size: u16, counted: u32) -> Vec<u8> {
    let sectors = (entries + 1) * step / SECTOR + 1_024;
    let mut disk = varied(sectors);
    write_at(&mut disk, 0, b"ER");
    write_at(&mut disk, 2, &block_size.to_be_bytes());
    write_at(
        &mut disk,
        4,
        &number(sectors * SECTOR / usize::from(block_size)).to_be_bytes(),
    );
    for nth in 1..=entries {
        let mut entry = vec![0u8; 136];
        write_at(&mut entry, 0, b"PM");
        write_at(&mut entry, 4, &counted.to_be_bytes());
        let first = (entries + 1 + nth % 100) * SECTOR / step.min(SECTOR * 2);
        write_at(&mut entry, 8, &number(first).to_be_bytes());
        write_at(&mut entry, 12, &1u32.to_be_bytes());
        let holds: &[u8] = if nth == 1 {
            b"Apple_partition_map"
        } else {
            b"Apple_HFS"
        };
        write_at(&mut entry, 48, holds);
        write_at(&mut disk, nth * step, &entry);
    }
    disk
}

fn boot_records() -> Vec<Shape> {
    vec![
        Shape::new("a chain of logical partitions", 200, |links| {
            chain(links, 2, EXTENDED, false, 1)
        })
        .mostly_small_objects(),
        Shape::new("a chain that turns back", 200, |links| {
            chain(links, 2, EXTENDED, true, 1)
        })
        .mostly_small_objects(),
        Shape::new("a chain only Debar reads", 200, |links| {
            chain(links, 2, EXTENDED_BY_BLOCKS, false, 1)
        })
        .mostly_small_objects(),
        Shape::new("a chain that lists three partitions a link", 200, |links| {
            chain(links, 4, EXTENDED_BY_BLOCKS, false, 3)
        })
        .mostly_small_objects(),
        Shape::new("a chain of nothing but links", 400, |links| {
            chain(links, 1, EXTENDED_BY_BLOCKS, true, 0)
        })
        .mostly_small_objects(),
        Shape::new("a partition of every size of sector", 400, |sectors| {
            let mut disk = varied(40 * sectors);
            let slots = [
                slot(DATA, 1, number(sectors)),
                slot(DATA, 2, number(sectors)),
            ];
            put(&mut disk, 0, &boot_record(b"", &slots));
            disk
        }),
        Shape::new("a table refused behind another mark", 400, |links| {
            let mut disk = chain(links, 2, EXTENDED, false, 1);
            write_at(&mut disk, 0, b"GIF89a");
            write_at(&mut disk, 446, &[1]);
            disk
        })
        .mostly_small_objects(),
        Shape::new("a mark and no table", 4_000, |sectors| {
            let mut disk = varied(sectors);
            put(&mut disk, 0, &boot_record(b"", &[]));
            disk
        }),
    ]
}

fn guid_tables() -> Vec<Shape> {
    vec![
        Shape::new("a sector for each entry", 400, |entries| {
            let start = first_usable(entries, ENTRY_BYTES);
            let each = (0..entries).map(|nth| (start + nth, start + nth));
            GuidTable::of(each.collect()).on_a_disk(entries)
        })
        .mostly_small_objects(),
        Shape::new("a gap behind each entry", 400, |entries| {
            let start = first_usable(entries, ENTRY_BYTES);
            let each = (0..entries).map(|nth| (start + 2 * nth, start + 2 * nth));
            GuidTable::of(each.collect()).on_a_disk(2 * entries)
        })
        .mostly_small_objects(),
        Shape::new("one range in every entry", 2_000, |entries| {
            let start = first_usable(entries, ENTRY_BYTES);
            GuidTable::of(vec![(start, start + 3); entries]).on_a_disk(8)
        }),
        Shape::new("ranges that overlap", 40, |entries| {
            let start = first_usable(entries, ENTRY_BYTES);
            let each = (0..entries).map(|nth| (start + nth, start + 2 * entries));
            GuidTable::of(each.collect()).on_a_disk(2 * entries + 1)
        }),
        Shape::new("ranges outside the disk", 4_000, |entries| {
            GuidTable::of(vec![(1 << 40, 1 << 41); entries]).on_a_disk(8)
        }),
        Shape::new("ranges that end before they start", 4_000, |entries| {
            GuidTable::of(vec![(9, 8); entries]).on_a_disk(8)
        }),
        Shape::new("entries of odd length", 1_000, |entries| {
            let start = first_usable(entries, 129);
            GuidTable {
                entry_bytes: 129,
                ranges: vec![(start, start); entries],
            }
            .on_a_disk(8)
        }),
        Shape::new(
            "one table named by ten headers",
            400,
            one_table_named_by_ten_headers,
        ),
        Shape::new("a table whose checksum is wrong", 1_000, |entries| {
            let start = first_usable(entries, ENTRY_BYTES);
            let mut disk = GuidTable::of(vec![(start, start); entries]).on_a_disk(8);
            put(&mut disk, 2, &[1]);
            disk
        }),
    ]
}

fn apple_maps() -> Vec<Shape> {
    vec![
        Shape::new("a map of small blocks", 200, |entries| {
            apple_map(entries, 512, 512, number(entries))
        })
        .mostly_small_objects(),
        Shape::new("a map read in both sizes of block", 200, |entries| {
            apple_map(entries, 512, 2048, number(entries))
        })
        .mostly_small_objects(),
        Shape::new("a map of larger blocks", 200, |entries| {
            apple_map(entries, 1024, 1024, number(entries))
        }),
        Shape::new("a map of the largest blocks", 100, |entries| {
            apple_map(entries, 4096, 4096, number(entries))
        }),
        Shape::new(
            "a map that counts more than the disk holds",
            200,
            |entries| apple_map(entries, 512, 512, u32::MAX),
        )
        .mostly_small_objects(),
        Shape::new("a map that counts one entry", 200, |entries| {
            apple_map(entries, 512, 512, 1)
        })
        .mostly_small_objects(),
        Shape::new("a map of a block size of its own", 200, |entries| {
            apple_map(entries, 512, u16::MAX, number(entries))
        })
        .mostly_small_objects(),
    ]
}

fn disks_in_partitions() -> Vec<Shape> {
    let nested = |levels: usize, slots: &'static [(u32, u32)]| {
        move |sectors: usize| {
            let mut disk = varied(sectors);
            for level in 0..levels {
                let listed: Vec<Slot> = slots
                    .iter()
                    .map(|(first, less)| slot(DATA, *first, number(sectors - level) - first - less))
                    .collect();
                put(&mut disk, level, &boot_record(b"", &listed));
            }
            disk
        }
    };
    vec![
        Shape::new("a disk in each partition", 200, nested(6, &[(1, 0)])),
        Shape::new(
            "two disks in each partition",
            100,
            nested(4, &[(1, 0), (2, 0)]),
        ),
    ]
}

#[test]
fn reading_a_partition_table_costs_what_it_is_charged() {
    let shapes = [
        boot_records(),
        guid_tables(),
        apple_maps(),
        disks_in_partitions(),
    ];

    work_cost::each_costs_what_it_is_charged(
        "partition-table-walk-cost",
        FILE_TYPES,
        &shapes.into_iter().flatten().collect::<Vec<Shape>>(),
    );
}
